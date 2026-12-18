-- AEGIS Production PostgreSQL Schema (v2.0)
-- Execute with: psql "$AEGIS_PG_DSN" -f deploy/postgres_schema.sql

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    snapshot JSONB NOT NULL,
    score DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    source TEXT NOT NULL,
    settings JSONB NOT NULL,
    rejected JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS run_cases (
    run_id TEXT REFERENCES runs(id),
    case_id TEXT REFERENCES cases(id),
    PRIMARY KEY (run_id, case_id)
);

CREATE TABLE IF NOT EXISTS notes (
    id BIGSERIAL PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    created_at TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_workflows (
    case_id TEXT PRIMARY KEY REFERENCES cases(id),
    status TEXT NOT NULL DEFAULT 'open',
    assigned_analyst TEXT NOT NULL DEFAULT '',
    resolution_reason TEXT NOT NULL DEFAULT '',
    workspace TEXT NOT NULL DEFAULT 'default',
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users_rbac (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    display_name TEXT NOT NULL,
    workspace TEXT NOT NULL DEFAULT 'default',
    password_hash TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);
