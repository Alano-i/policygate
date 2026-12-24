// Package dashboard aggregates read-only panel data and local observations.
package dashboard

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
	"policygate/gateway/internal/panel/api"
)

const geoRetention = 30 * 24 * time.Hour

const schema = `CREATE TABLE IF NOT EXISTS node_latency_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_name TEXT NOT NULL,
    delay_ms INTEGER,
    ok INTEGER NOT NULL,
    sampled_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_node_latency_node_ts ON node_latency_history(node_name, sampled_at);
CREATE INDEX IF NOT EXISTS idx_node_latency_ts ON node_latency_history(sampled_at);
CREATE TABLE IF NOT EXISTS node_geo_cache (
    cache_key TEXT PRIMARY KEY,
    country_code TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    province TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    lat REAL,
    lng REAL,
    asn TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    backbone_tags TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
`

func openDB(root string) (*sql.DB, error) {
	path := filepath.Join(root, "dashboard.db")
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if st, e := os.Lstat(path + suffix); e == nil && !st.Mode().IsRegular() {
			return nil, errors.New("invalid dashboard database file")
		} else if e != nil && !os.IsNotExist(e) {
			return nil, e
		}
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=busy_timeout(10000)"}
	db, e := sql.Open("sqlite", uri.String())
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	if _, e = db.Exec(schema); e != nil {
		db.Close()
		return nil, e
	}
	return db, nil
}

func (s *Service) Close() error {
	if s.db == nil {
		return nil
	}
	s.calibrationMu.Lock()
	done := s.calibrating
	s.calibrationMu.Unlock()
	if done != nil {
		<-done
	}
	return s.db.Close()
}

func prune(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM node_latency_history WHERE sampled_at < ?", now.Add(-48*time.Hour).Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM node_geo_cache WHERE source!='manual' AND (updated_at < ? OR rowid IN (
 SELECT rowid FROM node_geo_cache ORDER BY cache_key=? DESC,updated_at DESC,rowid DESC LIMIT -1 OFFSET 500))`, now.Add(-geoRetention).Unix(), origin)
	return err
}

func (s *Service) write(ctx context.Context, samples map[string]*int, geo []entry) (int64, error) {
	if s.db == nil {
		return 0, sql.ErrConnDone
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now()
	for name, d := range samples {
		if _, err = tx.ExecContext(ctx, "INSERT INTO node_latency_history(node_name,delay_ms,ok,sampled_at) VALUES(?,?,?,?)", name, d, d != nil, now.Unix()); err != nil {
			return 0, err
		}
	}
	for _, g := range geo {
		tags, _ := json.Marshal(g.tags)
		if _, err = tx.ExecContext(ctx, upsertGeo, g.key, g.code, g.country, g.province, g.city, g.lat, g.lng, g.asn, g.isp, string(tags), g.source, now.Unix()); err != nil {
			return 0, err
		}
	}
	if err := prune(ctx, tx, now); err != nil {
		return 0, err
	}
	return now.Unix(), tx.Commit()
}

type entry struct {
	key, code, country, province, city string
	lat, lng                           *float64
	asn, isp, source                   string
	tags                               []string
}

func (g entry) view(updated int64) api.M {
	return api.M{"country_code": g.code, "country": g.country, "province": g.province, "city": g.city, "lat": g.lat, "lng": g.lng, "asn": g.asn, "isp": g.isp, "backbone_tags": g.tags, "source": g.source, "updated_at": updated}
}

// A probe has no coordinates. Keep trace provenance across repeated
// probes, but invalidate coordinates if the exit country changes.
const keepTrace = `excluded.source='exit_probe' AND source='route_trace' AND (
 ((country_code='' OR excluded.country_code='') AND country<>'' AND country=excluded.country COLLATE NOCASE) OR
 (excluded.country_code<>'' AND (country_code=excluded.country_code OR country=excluded.country_code COLLATE NOCASE)))`
const upsertGeo = `INSERT INTO node_geo_cache
 (cache_key,country_code,country,province,city,lat,lng,asn,isp,backbone_tags,source,updated_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET
 lat=CASE WHEN ` + keepTrace + ` THEN lat ELSE excluded.lat END,
 lng=CASE WHEN ` + keepTrace + ` THEN lng ELSE excluded.lng END,
 backbone_tags=CASE WHEN ` + keepTrace + ` THEN backbone_tags ELSE excluded.backbone_tags END,
 source=CASE WHEN ` + keepTrace + ` THEN source ELSE excluded.source END,
 country_code=excluded.country_code,country=excluded.country,province=excluded.province,
 city=CASE WHEN ` + keepTrace + ` AND excluded.city='' THEN city ELSE excluded.city END,
 asn=excluded.asn,isp=excluded.isp,updated_at=excluded.updated_at
 WHERE source!='manual' OR excluded.source='manual'`

// Recheck after scheduling so concurrent startup and summary reads share one observation.
func (s *Service) needsOrigin(ctx context.Context) bool {
	var lat, lng *float64
	err := s.db.QueryRowContext(ctx, `SELECT lat,lng FROM node_geo_cache
		WHERE cache_key=? AND (source='manual' OR updated_at>=?)`, origin, time.Now().Add(-geoRetention).Unix()).Scan(&lat, &lng)
	return err == sql.ErrNoRows || err == nil && !validCoords(lat, lng)
}

func (s *Service) geo(ctx context.Context) api.M {
	out := api.M{}
	if s.db == nil {
		return out
	}
	rows, err := s.db.QueryContext(ctx, `SELECT cache_key,country_code,country,province,city,lat,lng,asn,isp,backbone_tags,source,updated_at
 FROM node_geo_cache WHERE source='manual' OR updated_at>=?`, time.Now().Add(-geoRetention).Unix())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var g entry
		var tags string
		var updated int64
		if rows.Scan(&g.key, &g.code, &g.country, &g.province, &g.city, &g.lat, &g.lng, &g.asn, &g.isp, &tags, &g.source, &updated) != nil {
			continue
		}
		json.Unmarshal([]byte(tags), &g.tags)
		if g.key == origin && !validCoords(g.lat, g.lng) {
			continue
		}
		out[g.key] = g.view(updated)
	}
	return out
}

func (s *Service) history(ctx context.Context, hours int) []api.M {
	series := []api.M{}
	if s.db == nil {
		return series
	}
	rows, err := s.db.QueryContext(ctx, `SELECT node_name,sampled_at,delay_ms,ok FROM node_latency_history
 WHERE sampled_at>=? ORDER BY node_name,sampled_at,id`, time.Now().Unix()-int64(hours)*3600)
	if err != nil {
		return series
	}
	defer rows.Close()
	var current api.M
	for rows.Next() {
		var name string
		var ts int64
		var d *int
		var ok bool
		if rows.Scan(&name, &ts, &d, &ok) != nil {
			continue
		}
		if current["node_name"] != name {
			current = api.M{"node_name": name, "points": []api.M{}}
			series = append(series, current)
		}
		current["points"] = append(current["points"].([]api.M), api.M{"ts": ts, "delay_ms": d, "ok": ok})
	}
	return series
}
