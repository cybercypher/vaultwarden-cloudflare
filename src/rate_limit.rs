//! Attempt counters for password guessing, kept in D1 because KV cannot count atomically.
//!
//! Count first with `hit`, then `clear` or `refund` once the attempt turns out to be genuine,
//! so parallel requests cannot all slip in under the limit.

use serde::Deserialize;
use worker::D1Database;

use crate::db;
use crate::error::{Error, Result};

const MAX_ATTEMPTS: i64 = 10;
const WINDOW_SECS: i64 = 900;

#[derive(Deserialize)]
struct Count {
    count: i64,
}

pub async fn hit(d1: &D1Database, key: &str) -> Result<()> {
    let now = chrono::Utc::now().timestamp();
    let row: Option<Count> = db::query_one(
        d1,
        "INSERT INTO rate_limits (key, count, reset_at) VALUES (?1, 1, ?2 + ?3)
         ON CONFLICT(key) DO UPDATE SET
             count = CASE WHEN reset_at <= ?2 THEN 1 ELSE count + 1 END,
             reset_at = CASE WHEN reset_at <= ?2 THEN ?2 + ?3 ELSE reset_at END
         RETURNING count",
        &[db::val(key), db::val_i64(now), db::val_i64(WINDOW_SECS)],
    )
    .await?;
    if row.is_some_and(|r| r.count > MAX_ATTEMPTS) {
        return Err(Error::new("Too many attempts. Try again later.", 429));
    }
    Ok(())
}

/// Take back one `hit`.
pub async fn refund(d1: &D1Database, key: &str) {
    let _ =
        db::execute(d1, "UPDATE rate_limits SET count = count - 1 WHERE key = ?1 AND count > 0", &[db::val(key)]).await;
}

pub async fn clear(d1: &D1Database, key: &str) {
    let _ = db::execute(d1, "DELETE FROM rate_limits WHERE key = ?1", &[db::val(key)]).await;
}

pub fn login_key(email: &str) -> String {
    format!("login:{}", email.trim().to_lowercase())
}

/// The caller's address as Cloudflare reports it.
pub fn client_ip(req: &worker::Request) -> String {
    req.headers().get("CF-Connecting-IP").ok().flatten().unwrap_or_default()
}
