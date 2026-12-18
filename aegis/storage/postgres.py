"""PostgreSQL schema definition and connection validation utilities."""

from __future__ import annotations

from urllib.parse import urlsplit

POSTGRES_DDL = """-- AEGIS Production PostgreSQL Schema (v2.0)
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
CREATE TABLE IF NOT EXISTS alert_feedback (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    classification TEXT NOT NULL,
    analyst TEXT NOT NULL,
    comment TEXT NOT NULL,
    tuning_decision TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_versions (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    yaml_content TEXT NOT NULL,
    status TEXT NOT NULL,
    author TEXT NOT NULL,
    comment TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    actor TEXT NOT NULL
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
"""


def validate_postgres_dsn(dsn: str) -> dict[str, str]:
    """Parse and validate a PostgreSQL DSN without exposing credentials."""
    if not isinstance(dsn, str) or not dsn.strip():
        raise ValueError("PostgreSQL DSN cannot be empty.")
    parsed = urlsplit(dsn.strip())
    if parsed.scheme not in ("postgresql", "postgres"):
        raise ValueError("PostgreSQL DSN must start with postgresql:// or postgres://")
    if not parsed.hostname:
        raise ValueError("PostgreSQL DSN must include a hostname.")
    database = parsed.path.lstrip("/") or "aegis"
    return {
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": str(parsed.port or 5432),
        "database": database,
        "user": parsed.username or "aegis",
    }
