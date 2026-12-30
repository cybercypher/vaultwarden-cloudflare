//! Scheduled housekeeping (cron trigger).

use serde::Deserialize;
use worker::{D1Database, Env};

use crate::db;
use crate::error::Result;
use crate::util;

#[derive(Deserialize)]
struct Key {
    key: String,
}

pub async fn run(env: &Env) -> Result<()> {
    let d1 = env.d1("DB").map_err(|e| crate::error::Error::internal(e.to_string()))?;
    let now = chrono::Utc::now();

    db::execute(&d1, "DELETE FROM rate_limits WHERE reset_at < ?1", &[db::val_i64(now.timestamp())]).await?;
    sends(env, &d1).await?;
    // Unset keeps events forever, as upstream does.
    let keep = env.var("EVENTS_DAYS_RETAIN").ok().and_then(|v| v.to_string().parse::<i64>().ok());
    if let Some(days) = keep.filter(|d| *d > 0) {
        let limit = (now - chrono::Duration::days(days)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string();
        db::execute(&d1, "DELETE FROM event WHERE event_date < ?1", &[db::val(&limit)]).await?;
    }
    let day_ago = (now - chrono::Duration::days(1)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string();
    db::execute(&d1, "DELETE FROM auth_requests WHERE creation_date < ?1", &[db::val(&day_ago)]).await?;

    // Like upstream, items stay in the trash until the user empties it, unless the operator opts in.
    let days = env.var("TRASH_AUTO_DELETE_DAYS").ok().and_then(|v| v.to_string().parse::<i64>().ok());
    if let Some(days) = days.filter(|d| *d > 0) {
        let limit = (now - chrono::Duration::days(days)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string();
        trash(env, &d1, &limit).await?;
    }
    Ok(())
}

/// Sends past their deletion date, files included.
async fn sends(env: &Env, d1: &D1Database) -> Result<()> {
    let now = util::now_utc();
    let files: Vec<Key> = db::query_all(
        d1,
        "SELECT 'sends/' || uuid || '/' || json_extract(data, '$.id') AS key FROM sends
         WHERE deletion_date < ?1 AND atype = 1 AND json_extract(data, '$.id') IS NOT NULL",
        &[db::val(&now)],
    )
    .await?;
    for file in files {
        let _ = crate::storage::delete(env, &file.key).await;
    }
    db::execute(d1, "DELETE FROM sends WHERE deletion_date < ?1", &[db::val(&now)]).await
}

async fn trash(env: &Env, d1: &D1Database, limit: &str) -> Result<()> {
    const OLD: &str = "SELECT uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ?1";
    let files: Vec<Key> = db::query_all(
        d1,
        &format!(
            "SELECT 'attachments/' || cipher_uuid || '/' || id AS key FROM attachments WHERE cipher_uuid IN ({OLD})"
        ),
        &[db::val(limit)],
    )
    .await?;
    for file in files {
        let _ = crate::storage::delete(env, &file.key).await;
    }

    let mut queries: Vec<String> = ["folders_ciphers", "favorites", "archives", "ciphers_collections", "attachments"]
        .iter()
        .map(|table| format!("DELETE FROM {table} WHERE cipher_uuid IN ({OLD})"))
        .collect();
    queries.push("DELETE FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ?1".to_string());
    db::batch(d1, queries.iter().map(|q| (q.as_str(), vec![db::val(limit)])).collect()).await
}
