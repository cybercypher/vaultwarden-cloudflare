//! Organization policies. Some are only enforced by the clients (master password rules,
//! password generator); the ones a client could ignore are checked here as well.
//! Owners and admins are exempt, as in upstream Vaultwarden.

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::api::events::Actor;
use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{Membership, MEMBERSHIP_ADMIN, MEMBERSHIP_CONFIRMED, MEMBERSHIP_OWNER};
use crate::util;

pub const TWO_FACTOR: i32 = 0;
pub const SINGLE_ORG: i32 = 3;
pub const PERSONAL_OWNERSHIP: i32 = 5;
pub const DISABLE_SEND: i32 = 6;
pub const SEND_OPTIONS: i32 = 7;
/// ResetPassword (8) and RequireSso (4) need features this server does not have.
const SUPPORTED: [i32; 11] = [0, 1, 2, 3, 5, 6, 7, 14, 15, 16, 17];

/// Offset between a member's status and the same status while revoked.
pub const REVOKED_OFFSET: i32 = 128;

#[derive(Deserialize)]
struct Policy {
    uuid: String,
    org_uuid: String,
    atype: i32,
    enabled: i32,
    data: String,
}

impl Policy {
    fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "type": self.atype,
            "data": serde_json::from_str::<Value>(&self.data).unwrap_or(Value::Null),
            "enabled": self.enabled != 0,
            "revisionDate": util::format_date(&util::now_utc()),
            "object": "policy",
        })
    }
}

fn respond(value: &Value) -> Result<Response> {
    Ok(Response::from_json(value)?)
}

fn list_of(policies: &[Policy]) -> Result<Response> {
    let data: Vec<Value> = policies.iter().map(Policy::to_json).collect();
    respond(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))
}

/// Enabled policies of every organization the user has joined, for sync.
pub async fn for_user(user_uuid: &str, d1: &D1Database) -> Result<Vec<Value>> {
    let policies: Vec<Policy> = db::query_all(
        d1,
        "SELECT p.* FROM org_policies p JOIN users_organizations u ON u.org_uuid = p.org_uuid
         WHERE u.user_uuid = ?1 AND u.status >= 1 AND p.enabled = 1",
        &[db::val(user_uuid)],
    )
    .await?;
    Ok(policies.iter().map(Policy::to_json).collect())
}

/// Data of an enabled policy of this type that binds the user as an ordinary member.
pub async fn applying(user_uuid: &str, atype: i32, d1: &D1Database) -> Result<Option<Value>> {
    #[derive(Deserialize)]
    struct Row {
        data: String,
    }
    let rows: Vec<Row> = db::query_all(
        d1,
        "SELECT p.data FROM org_policies p JOIN users_organizations u ON u.org_uuid = p.org_uuid
         WHERE u.user_uuid = ?1 AND p.atype = ?2 AND p.enabled = 1 AND u.status >= 1 AND u.atype NOT IN (0, 1)",
        &[db::val(user_uuid), db::val_i32(atype)],
    )
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    // With several organizations, the strictest option wins.
    let parsed: Vec<Value> = rows.iter().filter_map(|r| serde_json::from_str(&r.data).ok()).collect();
    let strict = parsed.iter().find(|v| v["disableHideEmail"].as_bool() == Some(true));
    Ok(Some(strict.or(parsed.first()).cloned().unwrap_or(Value::Null)))
}

pub async fn forbid(user_uuid: &str, atype: i32, message: &str, d1: &D1Database) -> Result<()> {
    if applying(user_uuid, atype, d1).await?.is_some() {
        return Err(Error::bad_request(message));
    }
    Ok(())
}

pub async fn check_send(user_uuid: &str, data: &Value, d1: &D1Database) -> Result<()> {
    forbid(user_uuid, DISABLE_SEND, "An organization policy does not allow you to create Sends", d1).await?;
    if data["hideEmail"].as_bool() == Some(true) {
        let options = applying(user_uuid, SEND_OPTIONS, d1).await?;
        if options.is_some_and(|o| o["disableHideEmail"].as_bool() == Some(true)) {
            return Err(Error::bad_request("An organization policy does not allow hiding your email address"));
        }
    }
    Ok(())
}

/// Call after removing a second factor: members of organizations that require one are revoked.
pub async fn enforce_two_factor(user_uuid: &str, d1: &D1Database) -> Result<()> {
    db::execute(
        d1,
        "UPDATE users_organizations SET status = status - 128
         WHERE user_uuid = ?1 AND status >= 1 AND atype NOT IN (0, 1)
           AND org_uuid IN (SELECT org_uuid FROM org_policies WHERE atype = 0 AND enabled = 1)
           AND NOT EXISTS (SELECT 1 FROM twofactor WHERE user_uuid = ?1 AND enabled = 1 AND atype < 1000)",
        &[db::val(user_uuid)],
    )
    .await
}

/// Whether the member may (again) take part in the organization.
pub async fn check_joining(member: &Membership, d1: &D1Database) -> Result<()> {
    if matches!(member.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN) {
        return Ok(());
    }
    #[derive(Deserialize)]
    struct Row {
        needs_two_factor: i32,
        single_org_conflict: i32,
    }
    let row: Option<Row> = db::query_one(
        d1,
        "SELECT
            (EXISTS (SELECT 1 FROM org_policies WHERE org_uuid = ?2 AND atype = 0 AND enabled = 1)
             AND NOT EXISTS (SELECT 1 FROM twofactor WHERE user_uuid = ?1 AND enabled = 1 AND atype < 1000))
                AS needs_two_factor,
            EXISTS (SELECT 1 FROM users_organizations u
                    WHERE u.user_uuid = ?1 AND u.org_uuid != ?2 AND u.status = 2
                      AND EXISTS (SELECT 1 FROM org_policies p WHERE p.atype = 3 AND p.enabled = 1
                                  AND (p.org_uuid = ?2 OR (p.org_uuid = u.org_uuid AND u.atype NOT IN (0, 1)))))
                AS single_org_conflict",
        &[db::val(&member.user_uuid), db::val(&member.org_uuid)],
    )
    .await?;
    match row {
        Some(r) if r.needs_two_factor != 0 => {
            Err(Error::bad_request("This organization requires two-step login on the member's account"))
        }
        Some(r) if r.single_org_conflict != 0 => {
            Err(Error::bad_request("A single organization policy forbids being in more than one organization"))
        }
        _ => Ok(()),
    }
}

async fn membership(req: &Request, env: &Env, org_id: &str) -> Result<(Membership, D1Database)> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    let membership: Membership = db::query_one(
        &d1,
        "SELECT * FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = ?3",
        &[db::val(&claims.sub), db::val(org_id), db::val_i32(MEMBERSHIP_CONFIRMED)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Not a member of this organization"))?;
    Ok((membership, d1))
}

async fn admin(req: &Request, env: &Env, org_id: &str) -> Result<(Membership, D1Database)> {
    let (membership, d1) = membership(req, env, org_id).await?;
    if !matches!(membership.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN) {
        return Err(Error::unauthorized("Only owners and admins can manage policies"));
    }
    Ok((membership, d1))
}

async fn org_policies(org_id: &str, d1: &D1Database) -> Result<Vec<Policy>> {
    db::query_all(d1, "SELECT * FROM org_policies WHERE org_uuid = ?1", &[db::val(org_id)]).await
}

fn placeholder(org_id: &str, atype: i32) -> Policy {
    Policy {
        uuid: util::get_uuid(),
        org_uuid: org_id.to_string(),
        atype,
        enabled: 0,
        data: "null".to_string(),
    }
}

/// GET /api/organizations/{org}/policies
pub async fn list(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (_, d1) = admin(&req, env, org_id).await?;
    list_of(&org_policies(org_id, &d1).await?)
}

/// GET /api/organizations/{org}/policies/{type} and …/master-password
pub async fn get(req: Request, env: &Env, org_id: &str, kind: &str) -> Result<Response> {
    let (atype, d1) = if kind == "master-password" {
        (1, membership(&req, env, org_id).await?.1)
    } else {
        let atype = kind.parse().map_err(|_| Error::not_found("Unknown policy"))?;
        (atype, admin(&req, env, org_id).await?.1)
    };
    let policy = org_policies(org_id, &d1).await?.into_iter().find(|p| p.atype == atype);
    respond(&policy.unwrap_or_else(|| placeholder(org_id, atype)).to_json())
}

/// PUT /api/organizations/{org}/policies/{type}
pub async fn put(mut req: Request, env: &Env, org_id: &str, kind: &str) -> Result<Response> {
    let (me, d1) = admin(&req, env, org_id).await?;
    let atype: i32 = kind.parse().map_err(|_| Error::not_found("Unknown policy"))?;
    if !SUPPORTED.contains(&atype) {
        return Err(Error::bad_request("This server does not support that policy"));
    }
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    // Newer clients wrap the policy.
    let body = if body["policy"].is_object() {
        &body["policy"]
    } else {
        &body
    };
    let enabled = body["enabled"].as_bool().ok_or_else(|| Error::bad_request("enabled required"))?;
    let data = if body["data"].is_object() {
        body["data"].to_string()
    } else {
        "null".to_string()
    };

    let id = util::get_uuid();
    let mut statements = vec![
        ("DELETE FROM org_policies WHERE org_uuid = ?1 AND atype = ?2", vec![db::val(org_id), db::val_i32(atype)]),
        (
            "INSERT INTO org_policies (uuid, org_uuid, atype, enabled, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![db::val(&id), db::val(org_id), db::val_i32(atype), db::val_i32(i32::from(enabled)), db::val(&data)],
        ),
    ];
    // Members who no longer comply are revoked, not removed, so an admin can restore them.
    if enabled && atype == TWO_FACTOR {
        statements.push((
            "UPDATE users_organizations SET status = status - 128
             WHERE org_uuid = ?1 AND status >= 1 AND atype NOT IN (0, 1)
               AND user_uuid NOT IN (SELECT user_uuid FROM twofactor WHERE enabled = 1 AND atype < 1000)",
            vec![db::val(org_id)],
        ));
    }
    if enabled && atype == SINGLE_ORG {
        statements.push((
            "UPDATE users_organizations SET status = status - 128
             WHERE org_uuid = ?1 AND status >= 1 AND atype NOT IN (0, 1)
               AND user_uuid IN (SELECT user_uuid FROM users_organizations WHERE org_uuid != ?1 AND status = 2)",
            vec![db::val(org_id)],
        ));
    }
    db::batch(&d1, statements).await?;
    Actor::new(&req, env, &me.user_uuid).policy(&d1, org_id, &id).await;

    let saved = Policy {
        uuid: id,
        org_uuid: org_id.to_string(),
        atype,
        enabled: i32::from(enabled),
        data,
    };
    respond(&saved.to_json())
}
