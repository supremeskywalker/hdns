CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username text NOT NULL UNIQUE CHECK (length(username) BETWEEN 3 AND 64),
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sessions (
    token_hash text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE dns_engines (id text PRIMARY KEY, name text NOT NULL);
INSERT INTO dns_engines VALUES ('adguard_home', 'AdGuard Home');
CREATE TABLE integrations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    engine text NOT NULL DEFAULT 'adguard_home' REFERENCES dns_engines(id),
    url text NOT NULL,
    credentials text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','connected','error','syncing','disabled')),
    last_error text,
    last_sync timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    description text NOT NULL DEFAULT '',
    categories text[] NOT NULL DEFAULT '{}',
    rules text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    ip text NOT NULL UNIQUE,
    policy_id uuid REFERENCES policies(id) ON DELETE RESTRICT,
    last_seen timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_policy_idx ON devices(policy_id);
CREATE TABLE filtering_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    domain text NOT NULL UNIQUE CHECK (length(domain) BETWEEN 1 AND 253),
    kind text NOT NULL CHECK (kind IN ('allow','block')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE dns_queries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    integration_id uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    source_id text NOT NULL,
    occurred_at timestamptz NOT NULL,
    domain text NOT NULL,
    client text NOT NULL,
    record_type text NOT NULL,
    blocked boolean NOT NULL,
    elapsed_ms double precision NOT NULL DEFAULT 0,
    response jsonb NOT NULL DEFAULT '{}',
    UNIQUE (integration_id, source_id)
);
CREATE INDEX dns_queries_time_idx ON dns_queries(occurred_at DESC, id DESC);
CREATE INDEX dns_queries_client_time_idx ON dns_queries(client, occurred_at DESC);
CREATE INDEX dns_queries_domain_time_idx ON dns_queries(domain, occurred_at DESC);
CREATE INDEX dns_queries_blocked_time_idx ON dns_queries(occurred_at DESC) WHERE blocked;
CREATE TABLE app_settings (
    id boolean PRIMARY KEY DEFAULT true CHECK(id),
    retention_days integer NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    sync_interval_seconds integer NOT NULL DEFAULT 60 CHECK (sync_interval_seconds BETWEEN 30 AND 86400),
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO app_settings(id) VALUES (true);
CREATE TABLE audit_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id uuid REFERENCES users(id) ON DELETE SET NULL,
    action text NOT NULL,
    entity text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_time_idx ON audit_logs(created_at DESC);
CREATE VIEW analytics_hourly AS
SELECT integration_id, date_trunc('hour', occurred_at) AS hour,
       count(*) AS queries, count(*) FILTER (WHERE blocked) AS blocked
FROM dns_queries GROUP BY integration_id, date_trunc('hour', occurred_at);
