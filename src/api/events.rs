//! Organization event log. Off unless ORG_EVENTS_ENABLED is "true", as in upstream.

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::access::{self, Level};
use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{Membership, MEMBERSHIP_ADMIN, MEMBERSHIP_CONFIRMED, MEMBERSHIP_OWNER};
use crate::util;

// Event numbers the Bitwarden clients know.
pub const USER_LOGGED_IN: i32 = 1000;
pub const USER_FAILED_LOGIN: i32 = 1005;
pub const USER_FAILED_2FA: i32 = 1006;
pub const CIPHER_CREATED: i32 = 1100;
pub const CIPHER_UPDATED: i32 = 1101;
pub const CIPHER_DELETED: i32 = 1102;
pub const CIPHER_SHARED: i32 = 1105;
pub const CIPHER_COLLECTIONS: i32 = 1106;
pub const CIPHER_SOFT_DELETED: i32 = 1115;
pub const CIPHER_RESTORED: i32 = 1116;
pub const COLLECTION_CREATED: i32 = 1300;
pub const COLLECTION_UPDATED: i32 = 1301;
pub const COLLECTION_DELETED: i32 = 1302;
pub const GROUP_CREATED: i32 = 1400;
pub const GROUP_UPDATED: i32 = 1401;
pub const GROUP_DELETED: i32 = 1402;
pub const MEMBER_INVITED: i32 = 1500;
pub const MEMBER_CONFIRMED: i32 = 1501;
pub const MEMBER_UPDATED: i32 = 1502;
pub const MEMBER_REMOVED: i32 = 1503;
pub const MEMBER_GROUPS: i32 = 1504;
pub const MEMBER_REVOKED: i32 = 1511;
pub const MEMBER_RESTORED: i32 = 1512;
pub const POLICY_UPDATED: i32 = 1700;

const PAGE: usize = 30;

pub fn enabled(env: &Env) -> bool {
    env.var("ORG_EVENTS_ENABLED").is_ok_and(|v| v.to_string() == "true")
}

/// Who is doing something, taken from the request. Logging never fails the action itself.
pub struct Actor {
    enabled: bool,
    user: String,
    device_type: Option<i32>,
    ip: String,
}

impl Actor {
    pub fn new(req: &Request, env: &Env, user_uuid: &str) -> Self {
        Self {
            enabled: enabled(env),
            user: user_uuid.to_string(),
            device_type: req.headers().get("Device-Type").ok().flatten().and_then(|v| v.parse().ok()),
            ip: crate::rate_limit::client_ip(req),
        }
    }

    /// For the login endpoint, where the device comes from the form rather than a header.
    pub fn device(env: &Env, user_uuid: &str, device_type: i32, ip: &str) -> Self {
        Self {
            enabled: enabled(env),
            user: user_uuid.to_string(),
            device_type: Some(device_type),
            ip: ip.to_string(),
        }
    }

    fn values(&self, kind: i32, ids: &str) -> Vec<wasm_bindgen::JsValue> {
        vec![
            db::val_i32(kind),
            db::val(&self.user),
            db::val_opt_i32(self.device_type),
            db::val(&self.ip),
            db::val(&util::now_utc()),
            db::val(ids),
        ]
    }

    /// One event per id (a JSON array) of `column` in an organization.
    async fn about(&self, d1: &D1Database, org_id: &str, kind: i32, column: &str, ids: &str) {
        if !self.enabled {
            return;
        }
        let mut values = self.values(kind, ids);
        values.push(db::val(org_id));
        let sql = format!(
            "INSERT INTO event (uuid, event_type, act_user_uuid, device_type, ip_address, event_date, {column}, org_uuid)
             SELECT lower(hex(randomblob(16))), ?1, ?2, ?3, ?4, ?5, value, ?7 FROM json_each(?6)"
        );
        let _ = db::execute(d1, &sql, &values).await;
    }

    pub async fn members(&self, d1: &D1Database, org_id: &str, kind: i32, ids: &[String]) {
        self.about(d1, org_id, kind, "org_user_uuid", &json!(ids).to_string()).await;
    }

    pub async fn collections(&self, d1: &D1Database, org_id: &str, kind: i32, ids: &[String]) {
        self.about(d1, org_id, kind, "collection_uuid", &json!(ids).to_string()).await;
    }

    pub async fn groups(&self, d1: &D1Database, org_id: &str, kind: i32, ids: &[String]) {
        self.about(d1, org_id, kind, "group_uuid", &json!(ids).to_string()).await;
    }

    pub async fn policy(&self, d1: &D1Database, org_id: &str, policy_id: &str) {
        self.about(d1, org_id, POLICY_UPDATED, "policy_uuid", &json!([policy_id]).to_string()).await;
    }

    /// Items (a JSON array of ids). Personal items are not logged. Call before deleting rows.
    pub async fn ciphers(&self, d1: &D1Database, kind: i32, ids: &str) {
        if !self.enabled {
            return;
        }
        let sql = "INSERT INTO event
                (uuid, event_type, act_user_uuid, device_type, ip_address, event_date, cipher_uuid, org_uuid)
             SELECT lower(hex(randomblob(16))), ?1, ?2, ?3, ?4, ?5, uuid, organization_uuid FROM ciphers
             WHERE organization_uuid IS NOT NULL AND uuid IN (SELECT value FROM json_each(?6))";
        let _ = db::execute(d1, sql, &self.values(kind, ids)).await;
    }

    /// Something a user did to their own account, shown in each of their organizations.
    pub async fn account(&self, d1: &D1Database, kind: i32) {
        if !self.enabled {
            return;
        }
        let sql = "INSERT INTO event
                (uuid, event_type, act_user_uuid, device_type, ip_address, event_date, user_uuid, org_uuid)
             SELECT lower(hex(randomblob(16))), ?1, ?2, ?3, ?4, ?5, ?6, org_uuid FROM users_organizations
             WHERE user_uuid = ?6 AND status = 2";
        let _ = db::execute(d1, sql, &self.values(kind, &self.user)).await;
    }
}

#[derive(Deserialize)]
struct Event {
    uuid: String,
    event_type: i32,
    user_uuid: Option<String>,
    org_uuid: Option<String>,
    cipher_uuid: Option<String>,
    collection_uuid: Option<String>,
    group_uuid: Option<String>,
    org_user_uuid: Option<String>,
    act_user_uuid: Option<String>,
    device_type: Option<i32>,
    ip_address: Option<String>,
    event_date: String,
    policy_uuid: Option<String>,
}

impl Event {
    fn to_json(&self) -> Value {
        json!({
            "type": self.event_type,
            "userId": self.user_uuid,
            "organizationId": self.org_uuid,
            "cipherId": self.cipher_uuid,
            "collectionId": self.collection_uuid,
            "groupId": self.group_uuid,
            "organizationUserId": self.org_user_uuid,
            "actingUserId": self.act_user_uuid,
            "deviceType": self.device_type,
            "ipAddress": self.ip_address,
            "date": util::format_date(&self.event_date),
            "policyId": self.policy_uuid,
            "object": "event",
        })
    }
}

/// A page of events matching `filter` (which uses ?4 and up), newest first.
/// The continuation token is "date|id": a bulk action gives many events the same date.
async fn page(req: &Request, d1: &D1Database, filter: &str, values: &[&str]) -> Result<Response> {
    let query: std::collections::HashMap<String, String> = req.url()?.query_pairs().into_owned().collect();
    let bound = |name: &str, fallback: &str| {
        query.get(name).map(|v| v.trim_end_matches('Z').to_string()).unwrap_or_else(|| fallback.to_string())
    };
    let start = bound("start", "0000");
    let token = query.get("continuationToken").and_then(|t| t.split_once('|'));
    // Without a token nothing is at the end date itself, as no id sorts before "".
    let (end, after) = match token {
        Some((date, id)) => (date.to_string(), id.to_string()),
        None => (bound("end", "9999"), String::new()),
    };

    let mut params = vec![db::val(&start), db::val(&end), db::val(&after)];
    params.extend(values.iter().map(|v| db::val(v)));
    let events: Vec<Event> = db::query_all(
        d1,
        &format!(
            "SELECT * FROM event
             WHERE event_date >= ?1 AND (event_date < ?2 OR (event_date = ?2 AND uuid < ?3)) AND {filter}
             ORDER BY event_date DESC, uuid DESC LIMIT {PAGE}"
        ),
        &params,
    )
    .await?;
    let next = (events.len() == PAGE).then(|| events.last().map(|e| format!("{}|{}", e.event_date, e.uuid))).flatten();
    let data: Vec<Value> = events.iter().map(Event::to_json).collect();
    Ok(Response::from_json(&json!({"data": data, "continuationToken": next, "object": "list"}))?)
}

async fn admin_of(req: &Request, env: &Env, org_id: &str) -> Result<D1Database> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    let member: Option<Membership> = db::query_one(
        &d1,
        "SELECT * FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = ?3",
        &[db::val(&claims.sub), db::val(org_id), db::val_i32(MEMBERSHIP_CONFIRMED)],
    )
    .await?;
    match member {
        Some(m) if matches!(m.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN) => Ok(d1),
        _ => Err(Error::unauthorized("Only owners and admins can read the event log")),
    }
}

/// GET /api/organizations/{org}/events
pub async fn organization(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let d1 = admin_of(&req, env, org_id).await?;
    page(&req, &d1, "org_uuid = ?4", &[org_id]).await
}

/// GET /api/organizations/{org}/users/{member}/events
pub async fn member(req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let d1 = admin_of(&req, env, org_id).await?;
    let filter = "org_uuid = ?4 AND (org_user_uuid = ?5 OR act_user_uuid =
        (SELECT user_uuid FROM users_organizations WHERE uuid = ?5 AND org_uuid = ?4))";
    page(&req, &d1, filter, &[org_id, member_id]).await
}

/// GET /api/ciphers/{id}/events
pub async fn cipher(req: Request, env: &Env, cipher_id: &str) -> Result<Response> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    if !access::can_access_cipher(cipher_id, &claims.sub, Level::Write, &d1).await? {
        return Err(Error::not_found("Item not found"));
    }
    page(&req, &d1, "cipher_uuid = ?4", &[cipher_id]).await
}

/// POST /events/collect: things only the client sees, like a password being revealed or copied.
pub async fn collect(mut req: Request, env: &Env) -> Result<Response> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(&req, &domain, env)?;
    if !enabled(env) {
        return Ok(Response::ok("")?);
    }
    let actor = Actor::new(&req, env, &claims.sub);
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    // Only item events (1107 to 1114), and only for organization items the caller can read.
    let items: Vec<Value> = body
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["type"].as_i64().is_some_and(|t| (1107..=1114).contains(&t)) && e["cipherId"].is_string())
        .take(200)
        .map(|e| json!({"type": e["type"], "cipher": e["cipherId"]}))
        .collect();
    let sql = format!(
        "INSERT INTO event
            (uuid, event_type, act_user_uuid, device_type, ip_address, event_date, cipher_uuid, org_uuid)
         SELECT lower(hex(randomblob(16))), json_extract(j.value, '$.type'), ?2, ?3, ?4, ?5,
                ciphers.uuid, ciphers.organization_uuid
         FROM json_each(?1) j JOIN ciphers ON ciphers.uuid = json_extract(j.value, '$.cipher')
         WHERE ciphers.organization_uuid IS NOT NULL
           AND ciphers.uuid IN (SELECT uuid FROM ciphers WHERE {})",
        access::cipher_filter("?2", Level::Read)
    );
    db::execute(
        &d1,
        &sql,
        &[
            db::val(&json!(items).to_string()),
            db::val(&claims.sub),
            db::val_opt_i32(actor.device_type),
            db::val(&actor.ip),
            db::val(&util::now_utc()),
        ],
    )
    .await?;
    Ok(Response::ok("")?)
}
