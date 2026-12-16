package contract

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"

	"policygate/gateway/internal/testgit"
)

// Keep the v1 writer independent of the application under test. Only time-bound
// fields, ephemeral keys and local transport addresses vary between runs.
const v1Policy = `devices:
  phone:
    clients:
    - clash
final: DIRECT
regions:
  list: []
routes:
- domain_suffix:
  - example.org
  tag: local
  to: DIRECT
scenes: []
version: 1
`
const v1Generation = "gen-20250102030405-00000001"
const v1Overlay = `{"experimental":{"clash_api":{"secret":"overlay-fixture"}}}`

func readFixture(t *testing.T, path string) string {
	t.Helper()
	raw, e := os.ReadFile(path)
	must(t, e)
	return string(raw)
}

func v1Hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func v1Session(now time.Time) string {
	expiry := now.Add(time.Hour).Unix()
	mac := hmac.New(sha256.New, []byte(admin))
	fmt.Fprintf(mac, "pg_session:%d", expiry)
	return fmt.Sprintf("pg_session=%d.%x", expiry, mac.Sum(nil))
}

func seedV1Traffic(t *testing.T, v volume, now time.Time) {
	// Copy while the writer is open so the rows exist only in the WAL at boot.
	src := filepath.Join(t.TempDir(), "traffic_stats.db")
	db, e := sql.Open("sqlite", src)
	must(t, e)
	defer db.Close()
	var journal string
	must(t, db.QueryRow("PRAGMA journal_mode=WAL").Scan(&journal))
	if journal != "wal" {
		t.Fatal("expected WAL")
	}
	_, e = db.Exec(readFixture(t, "testdata/traffic-v1.sql"))
	must(t, e)
	_, e = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	must(t, e)
	_, e = db.Exec(`INSERT INTO traffic_5m VALUES(?, 'edge', 1, 123, 456, 7)`, now.Truncate(5*time.Minute).Unix())
	must(t, e)
	_, e = db.Exec(`INSERT INTO traffic_hourly VALUES(?, '192.0.2.42', '192.0.2.42', '', '', 'fixture.example',
 'www.fixture.example', 'domain', 'local', 'edge', 1, 123, 456, 7)`, now.Truncate(time.Hour).Unix())
	must(t, e)
	for _, suffix := range []string{"", "-wal"} {
		raw, e := os.ReadFile(src + suffix)
		must(t, e)
		if len(raw) == 0 {
			t.Fatal("empty SQLite fixture")
		}
		must(t, os.WriteFile(filepath.Join(v.data, "traffic_stats.db"+suffix), raw, 0600))
	}
}

func seedV1Cert(t *testing.T, root string, now time.Time) (string, string) {
	const gen = "acme-prod-20250102030405-00000002"
	key := func() (*ecdsa.PrivateKey, string) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		raw, e := x509.MarshalPKCS8PrivateKey(k)
		must(t, e)
		return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	}
	_, account := key()
	k, private := key()
	chain, e := issueChain(k.Public())
	must(t, e)
	block, _ := pem.Decode(chain)
	leaf, e := x509.ParseCertificate(block.Bytes)
	must(t, e)
	fingerprint := v1Hash(string(block.Bytes))
	meta := object{"schema_version": 1, "environment": "production", "generation": gen, "generation_seq": 1, "fqdn": fq,
		"not_before": leaf.NotBefore, "not_after": leaf.NotAfter, "issued_at": now, "chain_length": 2,
		"leaf_sha256": fingerprint, "bundle_sha256": v1Hash(string(chain) + "\n" + private)}
	index := maps.Clone(meta)
	index["schema_version"] = 2
	index["by_fqdn"] = object{fq: meta}
	index["latest_fqdn"] = fq
	dir := filepath.Join(root, "acme/production")
	write(t, filepath.Join(dir, "current.json"), body(index))
	write(t, filepath.Join(dir, "state.json"), body(object{"schema_version": 1, "status": "valid", "fqdn": fq, "active_generation": gen,
		"gateway_installed_generation": gen, "gateway_installed_sha256": fingerprint,
		"gateway_installed_fqdn": fq, "pending_delivery_generation": ""}))
	write(t, filepath.Join(dir, "account.json"), body(object{"schema_version": 1, "account_url": "https://ca.example/acct", "created_at": now, "environment": "production", "tos_accepted": true}))
	write(t, filepath.Join(dir, "account_key.pem"), account)
	dir = filepath.Join(dir, "certs", gen)
	write(t, filepath.Join(dir, "meta.json"), body(meta))
	write(t, filepath.Join(dir, "chain.pem"), string(chain))
	write(t, filepath.Join(dir, "key.pem"), private)
	return gen, fingerprint
}

func seedV1Remote(t *testing.T, r *remote, mode, head string, now time.Time) {
	root := filepath.Join(r.secrets, "remote-access")
	save := func(name string, value object) { write(t, filepath.Join(root, name+".json"), body(value)) }
	// Normalized v1 draft with one grant. The gateway owns external TLS files.
	var draft object
	must(t, json.Unmarshal([]byte(readFixture(t, "testdata/draft-v1.json")), &draft))
	draft["mode"] = mode
	f := r.f
	if mode == "external" {
		draft["cert_source"] = object{"external_key_relpath": "key.pem", "external_chain_relpath": "chain.pem",
			"environment": "staging", "account_ref": "", "provider": "", "record_id": "", "zone": ""}
	} else {
		f.source, f.leaf = seedV1Cert(t, root, now)
		save("dns_credentials", object{"schema_version": 1, "credentials": object{"api_token": dnsSecret}, "provider": "cloudflare", "credential_fingerprint_short": "4e8309b1", "updated_at": now})
		f.publicWAN, f.address = true, "1.1.1.1"
		family := object{"family": "ipv4", "status": "synced",
			"current_ip": f.address, "owned_record_id": "addr", "owned_provider": "cloudflare",
			"owned_fqdn": fq, "zone_id": "zone", "zone_name": "fixture.example",
			"evidence_level":  "verified_direct",
			"last_updated_at": now, "last_remote_verified_at": now, "pending_candidate_ip": "", "consecutive_hits": 0, "first_seen_at": nil}
		save("ddns_state", object{"schema_version": 1, "provider": "cloudflare", "fqdn": fq, "ip_source": "public_probe", "families": object{"ipv4": family, "ipv6": object{"status": "disabled"}}})
		save("acme/staging/state", object{"schema_version": 1, "environment": "staging", "status": "idle"})
	}
	grant := firstRow(t, draft, "grants")
	r.grant = grant["id"].(string)
	ref := grant["credential_ref"].(string)
	scope := object{"credential_ref": ref, "grant_id": r.grant, "opaque_user_id": grant["opaque_user_id"]}
	cred := maps.Clone(scope)
	cred["protocol"], cred["secret"], cred["created_at"] = "trojan", r.credential, now
	cred["fingerprint_short"] = v1Hash("policygate:ra:cred-fp:v1:" + r.credential)[:12]
	save("credentials/"+ref, cred)
	save("draft", draft)
	save("tokens", object{"schema_version": 1, "tokens": []object{{"token_id": "rat-0000000000000001", "grant_id": r.grant, "device_id": "phone", "target": "clash",
		"generation_policy": "active", "created_at": now,
		"expires_at": now.Add(90 * 24 * time.Hour), "revoked": false, "revoked_at": nil,
		"token_hash": v1Hash("policygate:ra:device-token:v1:" + r.token)}}})
	save("revocations", object{"schema_version": 1, "revocation_version": 1, "credential_refs": object{}, "grant_ids": object{},
		"opaque_user_ids": object{},
		"token_ids":       object{"rat-0000000000000002": object{"revoked_at": now}}})
	save("intent", object{"status": "committed", "generation": v1Generation, "updated_at": now})

	// v1 stores every rendered byte in the private generation, even base clients.
	dir := "generations/" + v1Generation + "/"
	hashes, sizes, devices := object{}, object{}, object{}
	artifact := func(key, name, data string) {
		write(t, filepath.Join(root, dir, name), data)
		hashes[key] = v1Hash(data)
		if id, ok := strings.CutPrefix(key, "device:"); ok {
			devices[id] = len(data)
		} else {
			sizes[key] = len(data)
		}
	}
	r.variant = "proxies:\n  - {name: Home-main, type: trojan, server: " + fq + ", port: 4443, password: " + r.credential + "}\nrules:\n  - MATCH,DIRECT\n"
	artifact("device:phone:clash", "devices/phone.yaml", r.variant)
	artifact("clash", "clash.yaml", "proxies: []\nrules:\n  - MATCH,DIRECT\n")
	artifact("surge", "surge.conf", "[Rule]\nFINAL,DIRECT\n")
	artifact("singbox", "singbox.json", body(object{"inbounds": []object{{"type": "trojan", "listen": "192.0.2.19",
		"listen_port": 4443,
		"users":       []object{{"name": grant["opaque_user_id"], "password": r.credential}},
		"tls":         object{"enabled": true, "certificate_path": "chain.pem", "key_path": "key.pem"}}},
		"outbounds": []object{{"type": "direct", "tag": "direct"}}}))
	f.mode, f.gen, f.hash = mode, v1Generation, hashes["singbox"].(string)
	save(dir+"index", object{"schema_version": 1, "generation": f.gen, "created_at": now, "commit_sha": "",
		"remote_access_enabled": true, "remote_access_revision": 5,
		"singbox_sha256": f.hash, "sizes": sizes, "device_sizes": devices, "digests": hashes,
		"device_grants": object{"phone:clash": []object{scope}},
		"managed_users": []any{grant["opaque_user_id"]}, "managed_grant_ids": []string{r.grant}, "managed_credential_refs": []string{ref}})
	save("active", object{"config": draft, "active_generation": f.gen,
		"active_sha256": f.hash, "activated_at": now,
		"ever_enabled": true, "migrated": true, "emergency_disabled": false})
	manifest := object{"commit_sha": head, "short_sha": head[:7],
		"published_at": now, "message": "v1 live",
		"artifact_storage": "private", "private_generation": f.gen,
		"sizes": sizes, "device_sizes": devices,
		// Digest produced by v1 from the two enabled outbounds in seedV1.
		"nodes_fingerprint": "a0cd7f922cacbeb48c5e1f8ddbc708b826bc3a291d51fbb7e628dd91ff83b558",
		"remote_access":     object{"enabled": true, "mode": mode, "revision": 5, "generation": f.gen, "grant_count": 1, "endpoint_count": 1},
		"gateway_sync":      object{"driver": "native_agent", "endpoint": "unix://" + f.socket, "generation": f.gen, "sha": head, "ok": true, "applied_at": now}}
	write(t, filepath.Join(r.data, "live/manifest.json"), body(manifest))
}

func seedV1(t *testing.T, mode string) (*remote, string) {
	v := seed(t)
	now := time.Now().UTC().Truncate(time.Second)
	r := &remote{instance: &instance{volume: v}, t: t, f: mockRemote(t), token: "v1-device-fixture-only", credential: "v1-device-credential-fixture", cookie: v1Session(now)}
	testgit.Seed(t, v.data, 0)
	old := strings.Replace(v1Policy, "example.org", "example.net", 1)
	var stream strings.Builder
	for i, policy := range []string{old, v1Policy} {
		message := []string{"v1 draft", "v1 live"}[i] + "\n"
		fmt.Fprintf(&stream, "commit refs/heads/main\ncommitter Test <fixture@example.org> %d +0000\ndata %d\n%sM 100644 inline policy.yaml\ndata %d\n%s\n", 1700000000+i, len(message), message, len(policy), policy)
	}
	testgit.Run(t, v.data, stream.String(), "fast-import", "--quiet")
	r.sha = strings.TrimSpace(testgit.Run(t, v.data, "", "rev-parse", "HEAD^"))
	head := strings.TrimSpace(testgit.Run(t, v.data, "", "rev-parse", "HEAD"))
	write(t, filepath.Join(v.data, "policy.yaml"), v1Policy)
	write(t, filepath.Join(v.data, "live/policy.yaml"), v1Policy)
	write(t, filepath.Join(v.data, "live/rules.json"), `{"routes":[{"type":"inline","domain_suffix":["example.org"],"tag":"local","to":"DIRECT"}],"final":"DIRECT"}`)
	write(t, filepath.Join(v.data, "cache/subscriptions_meta.json"), `{"items":{"feed":{"last_status":"ok","total_parsed":1,"enabled_count":1,"format":"singbox","userinfo":{"total":4096}}}}`)
	seedV1Traffic(t, v, now)
	write(t, filepath.Join(v.secrets, "singbox-momo-overlay.json"), v1Overlay)
	write(t, filepath.Join(v.secrets, "tokens.json"), `{"tokens":[{"id":"fixture","token":"contract-sub","enabled":true}]}`)
	write(t, filepath.Join(v.secrets, "nodes.json"), `{"nodes":[{"id":"manual","enabled":true,"outbound":{"type":"trojan","server":"192.0.2.30","server_port":443,"tag":"edge","password":"node-fixture"},"tags":["west"],"tier":"premium"}]}`)
	write(t, filepath.Join(v.secrets, "subscriptions.json"), `{"subscriptions":[{"id":"feed","enabled":true,"name":"Media Feed","url":"https://feed.example/config?token=offline","tags":["media"]}]}`)
	write(t, filepath.Join(v.secrets, "subscriptions_cache/feed.json"), `{"outbounds":[{"type":"trojan","tag":"other","server":"192.0.2.31","server_port":443,"password":"feed-fixture"}]}`)
	write(t, filepath.Join(v.secrets, "unifi.env"), "UNIFI_HOST="+r.f.endpoint+"\nUNIFI_API_KEY="+password+"\n")
	write(t, filepath.Join(v.secrets, "agh.env"), "AGH_URL="+r.f.endpoint+"\nAGH_USERNAME=test\nAGH_PASSWORD="+password+"\n")
	write(t, filepath.Join(v.secrets, "vps_monitors.json"), `{"monitors":[{"id":"edge","name":"edge","node_name":"edge","provider":"kiwivm","enabled":true,"api_key":"quota-fixture"}]}`)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	block, e := ssh.MarshalPrivateKey(key, "fixture")
	must(t, e)
	pk, e := ssh.NewPublicKey(pub)
	must(t, e)
	write(t, filepath.Join(v.secrets, "ssh/id_ed25519"), string(pem.EncodeToMemory(block)))
	write(t, filepath.Join(v.secrets, "ssh/id_ed25519.pub"), string(ssh.MarshalAuthorizedKey(pk)))
	seedV1Remote(t, r, mode, head, now)
	return r, head
}

func verifyV1Traffic(t *testing.T, r *remote) {
	sum := r.api("GET", "traffic/summary", nil)
	check(t, sum["kpis"].(object), "total_bytes", 579)
	check(t, sum["kpis"].(object), "conn_count", 7)
	check(t, firstRow(t, sum, "domains"), "domain_root", "fixture.example")
	check(t, sum, "bucket_sec", 300)
	for _, row := range sum["trend"].([]any) {
		point := row.(object)
		if point["upload_bytes"] == float64(123) && point["download_bytes"] == float64(456) {
			return
		}
	}
	t.Fatal("missing v1 five-minute traffic")
}

func TestCT09Upgrade(t *testing.T) {
	for _, certMode := range []string{"external", "managed"} {
		t.Run(certMode, func(t *testing.T) {
			r, head := seedV1(t, certMode)
			v, f := r.volume, r.f
			prior := map[string]string{}
			must(t, filepath.Walk(v.secrets, func(path string, info os.FileInfo, e error) error {
				if e == nil && info.Mode().IsRegular() {
					prior[path] = v1Hash(readFixture(t, path))
				}
				return e
			}))
			scan := func() {
				r.scan(admin, password, r.cookie, "contract-sub", "quota-fixture", "overlay-fixture", "node-fixture", "feed-fixture", "token=offline")
			}
			if !t.Run("in-place", func(t *testing.T) {
				r.t = t
				r.instance = start(t, v, append(raEnv(f), "PATH="+t.TempDir())...)
				r.expect(t, 200, "GET", "/api/auth/status", "", "Cookie", r.cookie).check(t, "authenticated", true)
				r.expect(t, 401, "GET", "/api/status", "")
				status := r.expect(t, 200, "GET", "/api/status", "", "Cookie", r.cookie).json(t)
				check(t, status, "dirty", false)
				check(t, status, "gateway_synced", true)
				check(t, status["live"].(object), "commit_sha", head)
				check(t, r.api("GET", "policy", nil)["compile"].(object), "ok", true)
				if r.delivery() != r.variant || f.applies.Load() != 0 {
					t.Fatal("v1 private generation changed")
				}
				r.expect(t, 403, "GET", "/sub?device=phone&target=clash&token=contract-sub", "")
				for path, digest := range prior {
					if v1Hash(readFixture(t, path)) != digest {
						t.Errorf("boot changed %s", filepath.Base(path))
					}
				}
				if _, e := os.Stat(filepath.Join(v.secrets, "singbox-overlay.json")); !os.IsNotExist(e) {
					t.Fatal("legacy overlay shadowed")
				}
				check(t, r.api("GET", "settings/ssh", nil), "has_managed_key", true)
				features := r.api("GET", "features", nil)
				for k, want := range (object{"unifi_configured": true, "agh_configured": true,
					"remote_access_enabled": true, "vps_monitors_count": 1}) {
					check(t, features, k, want)
				}
				if !strings.Contains(body(r.api("GET", "nodes", nil)), "west") {
					t.Fatal("node metadata")
				}
				feed := firstRow(t, r.api("GET", "subscriptions", nil), "subscriptions")
				check(t, feed, "name", "Media Feed")
				check(t, feed, "total_parsed", 1)
				check(t, feed["userinfo"].(object), "total", 4096)
				verifyV1Traffic(t, r)
				state := r.api("GET", "remote-access", nil)
				check(t, state["dns_credentials_summary"].(object), "configured", certMode == "managed")
				check(t, state["acme_status"].(object), "production_ready_for_fqdn", certMode == "managed")
				if len(r.api("GET", "history", nil)["commits"].([]any)) != 2 {
					t.Fatal("import changed revision count")
				}
				mode(t, filepath.Join(v.data, "history/index.json"), 0600)
				for _, sha := range []string{r.sha, head} {
					rev := r.api("GET", "history/"+sha, nil)
					check(t, rev, "sha", sha)
					check(t, rev, "policy_yaml", testgit.Run(t, v.data, "", "show", sha+":policy.yaml"))
				}
				scan()
				rollback := "history/" + r.sha + "/rollback"
				check(t, r.api("POST", rollback, object{"auto_publish": false}), "restored_sha", r.sha)
				check(t, r.api("GET", "status", nil), "dirty", true)
				if !strings.Contains(readFixture(t, filepath.Join(v.data, "policy.yaml")), "example.net") {
					t.Fatal("draft rollback")
				}
				check(t, r.api("POST", "publish/reapply?sha="+head, object{}), "ok", true)
				draft := r.read("draft")
				draft["expected_revision"] = draft["revision"]
				delete(draft, "revision")
				draft["enabled"] = false
				r.api("PUT", "remote-access", draft)
				check(t, r.api("POST", rollback, object{"auto_publish": true, "reload_gateway": true}), "published", true)
				check(t, r.read("active")["config"].(object), "enabled", true)
				check(t, r.read("draft"), "enabled", false)
				check(t, r.read("active")["config"].(object), "mode", certMode)
				r.delivery()
				scan()
			}) {
				return
			}
			// Redirect provider requests for the managed DDNS check only after
			// boot, private delivery and rollback with the shipped entrypoint.
			r.t = t
			bin := binary
			if certMode == "managed" {
				bin = offlineBinary(t)
			}
			r.instance = startBinary(t, bin, v, raEnv(f)...)
			check(t, r.api("GET", "history/"+head, nil), "policy_yaml", v1Policy)
			if testgit.Run(t, v.data, "", "rev-parse", "HEAD") != head+"\n" {
				t.Fatal("v1 Git history modified")
			}
			verifyV1Traffic(t, r)
			r.delivery()
			if certMode == "managed" {
				check(t, r.read("ddns_state")["families"].(object)["ipv4"].(object), "status", "synced")
				synced := r.api("POST", "remote-access/managed/ddns/sync", object{})
				check(t, synced, "wrote_any", false)
				v4 := synced["ddns_status"].(object)["families"].(object)["ipv4"].(object)
				check(t, v4, "status", "synced")
				check(t, v4, "pending_candidate_ip", "")
				check(t, v4, "consecutive_hits", float64(0))
				check(t, v4, "first_seen_at", nil)
			}
			scan()
		})
	}
}
