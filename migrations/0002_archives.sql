-- Per-user archived ciphers.
CREATE TABLE IF NOT EXISTS archives (
    user_uuid TEXT NOT NULL,
    cipher_uuid TEXT NOT NULL,
    archived_at TEXT NOT NULL,
    PRIMARY KEY (user_uuid, cipher_uuid)
);
