-- Schema from the v1 traffic store, independent of v2 migrations.
CREATE TABLE IF NOT EXISTS traffic_5m (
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
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_rule ON traffic_hourly(rule, hour_ts);
