CREATE TABLE IF NOT EXISTS diagnostic_checks (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, elapsed_ms REAL, result_json TEXT, error TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_diagnostic_checks_time ON diagnostic_checks(created_at);
