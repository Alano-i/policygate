// Package traffic records Clash connection deltas and serves usage reports.
package traffic

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
	"policygate/gateway/internal/panel/api"
)

type M = api.M

const filename = "traffic_stats.db"
const schema = `CREATE TABLE IF NOT EXISTS traffic_5m (
    bucket_ts INTEGER NOT NULL,
    outbound TEXT NOT NULL,
    is_proxy INTEGER NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    conn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_ts, outbound)
);
CREATE INDEX IF NOT EXISTS idx_traffic_5m_ts ON traffic_5m(bucket_ts);

CREATE TABLE IF NOT EXISTS traffic_hourly (
    hour_ts INTEGER NOT NULL,
    client_key TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    container_host TEXT NOT NULL DEFAULT '',
    container_name TEXT NOT NULL DEFAULT '',
    domain_root TEXT NOT NULL,
    sample_host TEXT NOT NULL DEFAULT '',
    rule TEXT NOT NULL,
    scene TEXT NOT NULL,
    outbound TEXT NOT NULL,
    is_proxy INTEGER NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    conn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, client_key, domain_root, rule, scene, outbound)
);
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_ts ON traffic_hourly(hour_ts);
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_outbound ON traffic_hourly(outbound, hour_ts);
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_client ON traffic_hourly(client_key, hour_ts);
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_rule ON traffic_hourly(rule, hour_ts);`
const upsertShort = `INSERT INTO traffic_5m (bucket_ts, outbound, is_proxy, upload_bytes, download_bytes, conn_count)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(bucket_ts, outbound) DO UPDATE SET
    upload_bytes = upload_bytes + excluded.upload_bytes,
    download_bytes = download_bytes + excluded.download_bytes,
    conn_count = conn_count + excluded.conn_count`
const upsertHour = `INSERT INTO traffic_hourly (
    hour_ts, client_key, source_ip, container_host, container_name,
    domain_root, sample_host, rule, scene, outbound, is_proxy,
    upload_bytes, download_bytes, conn_count
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hour_ts, client_key, domain_root, rule, scene, outbound) DO UPDATE SET
    sample_host = CASE
        WHEN traffic_hourly.sample_host = '' THEN excluded.sample_host
        ELSE traffic_hourly.sample_host
    END,
    container_host = CASE
        WHEN traffic_hourly.container_host = '' THEN excluded.container_host
        ELSE traffic_hourly.container_host
    END,
    container_name = CASE
        WHEN traffic_hourly.container_name = '' THEN excluded.container_name
        ELSE traffic_hourly.container_name
    END,
    upload_bytes = upload_bytes + excluded.upload_bytes,
    download_bytes = download_bytes + excluded.download_bytes,
    conn_count = conn_count + excluded.conn_count`

var openSQLite = sql.Open

func openDB(root string) (*sql.DB, *sql.DB, error) {
	path := filepath.Join(root, filename)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if st, e := os.Lstat(path + suffix); e == nil && !st.Mode().IsRegular() {
			return nil, nil, errors.New("invalid traffic database file")
		} else if e != nil && !os.IsNotExist(e) {
			return nil, nil, e
		}
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=busy_timeout(10000)"}
	db, e := openSQLite("sqlite", uri.String())
	if e != nil {
		return nil, nil, e
	}
	db.SetMaxOpenConns(1)
	if _, e = db.Exec(schema); e != nil {
		db.Close()
		return nil, nil, e
	}
	readURI := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=query_only(ON)&_pragma=temp_store(MEMORY)&_pragma=busy_timeout(10000)"}
	readDB, e := openSQLite("sqlite", readURI.String())
	if e != nil {
		log.Printf("traffic: read-only SQLite pool open failed, falling back to single connection: %v", e)
		if readDB != nil {
			_ = readDB.Close()
		}
		readDB = nil
	} else {
		readDB.SetMaxOpenConns(4)
		readDB.SetMaxIdleConns(2)
		if e = readDB.Ping(); e != nil {
			log.Printf("traffic: read-only SQLite pool ping failed, falling back to single connection: %v", e)
			_ = readDB.Close()
			readDB = nil
		}
	}
	return db, readDB, nil
}

type bucket struct {
	ts       int64
	outbound string
}

type hour struct {
	ts                                  int64
	client, root, rule, scene, outbound string
}

type delta struct {
	proxy                  int
	ip, host, name, sample string
	up, down, count        int64
}

type buffer struct {
	short  map[bucket]delta
	hourly map[hour]delta
}

func newBuffer() buffer { return buffer{map[bucket]delta{}, map[hour]delta{}} }

func add[K comparable](rows map[K]delta, key K, v delta) {
	if prev, ok := rows[key]; ok {
		prev.up += v.up
		prev.down += v.down
		prev.count += v.count
		v = prev
	}
	rows[key] = v
}

func (b buffer) write(db *sql.DB, prune bool, now int64) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	short, err := tx.Prepare(upsertShort)
	if err != nil {
		return err
	}
	defer short.Close()
	hourly, err := tx.Prepare(upsertHour)
	if err != nil {
		return err
	}
	defer hourly.Close()
	for k, v := range b.short {
		if _, err = short.Exec(k.ts, k.outbound, v.proxy, v.up, v.down, v.count); err != nil {
			return err
		}
	}
	for k, v := range b.hourly {
		if _, err = hourly.Exec(k.ts, k.client, v.ip, v.host, v.name, k.root, v.sample, k.rule, k.scene, k.outbound, v.proxy, v.up, v.down, v.count); err != nil {
			return err
		}
	}
	if prune {
		if _, err = tx.Exec("DELETE FROM traffic_5m WHERE bucket_ts < ?", now-7*86400); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM traffic_hourly WHERE hour_ts < ?", now-90*86400); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Serialize flushes, but release the collector lock during SQLite I/O. On
// rollback restore the older rows and merge any deltas received meanwhile.
func (c *TrafficCollector) flush(now time.Time) error {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	prune := now.Sub(c.lastPrune) >= 6*time.Hour
	c.mu.Lock()
	b := c.pending
	if len(b.hourly) == 0 && !prune {
		c.mu.Unlock()
		return nil
	}
	c.pending = newBuffer()
	c.mu.Unlock()
	err := b.write(c.db, prune, now.Unix())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		for k, v := range c.pending.short {
			add(b.short, k, v)
		}
		for k, v := range c.pending.hourly {
			add(b.hourly, k, v)
		}
		c.pending = b
		c.lastError = "flush: SQLite write failed"
		return err
	}
	if prune {
		c.lastPrune = now
	}
	if len(b.hourly) > 0 {
		c.flushes++
		c.lastFlush = api.Now()
	}
	return nil
}

// report evaluates parameterized queries on a single consistent snapshot.

type report struct {
	ctx context.Context
	tx  *sql.Tx
	err error
}

func (q *report) rows(query string, args ...any) []M {
	out := []M{}
	if q.err != nil {
		return out
	}
	rows, e := q.tx.QueryContext(q.ctx, query, args...)
	if e != nil {
		q.err = e
		return out
	}
	defer rows.Close()
	keys, e := rows.Columns()
	if e != nil {
		q.err = e
		return out
	}
	values := make([]any, len(keys))
	ptrs := make([]any, len(keys))
	for i := range values {
		ptrs[i] = &values[i]
	}
	for rows.Next() {
		if q.err = rows.Scan(ptrs...); q.err != nil {
			return out
		}
		m := M{}
		for i, k := range keys {
			m[k] = values[i]
		}
		out = append(out, m)
	}
	q.err = rows.Err()
	return out
}

func (q *report) one(query string, args ...any) M {
	if rows := q.rows(query, args...); len(rows) > 0 {
		return rows[0]
	}
	return M{}
}
