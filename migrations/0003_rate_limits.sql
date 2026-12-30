CREATE TABLE IF NOT EXISTS rate_limits (
    key      TEXT PRIMARY KEY,
    count    INTEGER NOT NULL,
    reset_at INTEGER NOT NULL
);

-- last_used now holds the TOTP time step, not a Unix timestamp. Safe to run again.
UPDATE twofactor SET last_used = 0 WHERE last_used > 1000000000;
