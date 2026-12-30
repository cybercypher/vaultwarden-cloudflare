//! Actions on many members, collections or items at once, and import into an organization.
//! Each handler works on whole sets, because a Worker request may only run 50 queries.

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::access::{self, cipher_filter, Level};
use crate::api::events::{self, Actor};
use crate::api::policies::{self, REVOKED_OFFSET};
use crate::api::vault::{d1, domain};
use crate::auth::{self, LoginJwtClaims};
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{
    Membership, Organization, MEMBERSHIP_ACCEPTED, MEMBERSHIP_ADMIN, MEMBERSHIP_CONFIRMED, MEMBERSHIP_INVITED,
    MEMBERSHIP_OWNER,
};
use crate::models::Cipher;
use crate::util;

/// Upper bound for one bulk request that needs a query or an email per member.
const MAX_BULK: usize = 30;

fn list_of(data: Vec<Value>) -> Result<Response> {
    Ok(Response::from_json(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))?)
}

fn empty() -> Result<Response> {
    Ok(Response::ok("")?)
}

async fn body(req: &mut Request) -> Result<Value> {
    req.json().await.map_err(|e| Error::bad_request(e.to_string()))
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect()
}

async fn caller(req: &Request, env: &Env, org_id: &str) -> Result<(LoginJwtClaims, Membership, D1Database)> {
    let claims = auth::get_auth_user(req, &domain(env), env)?;
    let d1 = d1(env)?;
    let membership: Membership = db::query_one(
        &d1,
        "SELECT * FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = ?3",
        &[db::val(&claims.sub), db::val(org_id), db::val_i32(MEMBERSHIP_CONFIRMED)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Not a member of this organization"))?;
    Ok((claims, membership, d1))
}

fn require_admin(m: &Membership) -> Result<()> {
    if matches!(m.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN) {
        Ok(())
    } else {
        Err(Error::unauthorized("Only owners and admins can do this"))
    }
}

async fn all_members(org_id: &str, d1: &D1Database) -> Result<Vec<Membership>> {
    db::query_all(d1, "SELECT * FROM users_organizations WHERE org_uuid = ?1", &[db::val(org_id)]).await
}

fn bulk_result(id: &str, error: &str) -> Value {
    json!({"id": id, "error": error, "object": "OrganizationBulkConfirmStatus"})
}

/// POST /api/organizations/{org}/users/public-keys
pub async fn public_keys(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (_, me, d1) = caller(&req, env, org_id).await?;
    require_admin(&me)?;
    let ids = json!(strings(&body(&mut req).await?["ids"])).to_string();
    #[derive(Deserialize)]
    struct Row {
        uuid: String,
        user_uuid: String,
        public_key: Option<String>,
    }
    let rows: Vec<Row> = db::query_all(
        &d1,
        "SELECT uo.uuid, uo.user_uuid, u.public_key FROM users_organizations uo
         JOIN users u ON u.uuid = uo.user_uuid
         WHERE uo.org_uuid = ?1 AND uo.uuid IN (SELECT value FROM json_each(?2))",
        &[db::val(org_id), db::val(&ids)],
    )
    .await?;
    list_of(
        rows.into_iter()
            .map(|r| {
                json!({"id": r.uuid, "userId": r.user_uuid, "key": r.public_key,
                       "object": "organizationUserPublicKeyResponseModel"})
            })
            .collect(),
    )
}

/// POST /api/organizations/{org}/users/confirm
pub async fn confirm(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (claims, me, d1) = caller(&req, env, org_id).await?;
    require_admin(&me)?;
    let data = body(&mut req).await?;
    let keys = data["keys"].as_array().ok_or_else(|| Error::bad_request("keys required"))?;
    if keys.len() > MAX_BULK {
        return Err(Error::bad_request(format!("Select at most {MAX_BULK} members at a time")));
    }
    let members = all_members(org_id, &d1).await?;

    let mut results = Vec::new();
    let mut statements = Vec::new();
    let mut done = Vec::new();
    for entry in keys {
        let id = entry["id"].as_str().unwrap_or_default();
        let key = entry["key"].as_str().filter(|k| !k.is_empty());
        let member = members.iter().find(|m| m.uuid == id && m.status == MEMBERSHIP_ACCEPTED);
        let error = match (member, key) {
            (Some(member), Some(key)) => {
                if member.atype == MEMBERSHIP_OWNER && me.atype != MEMBERSHIP_OWNER {
                    "Only owners can confirm owners".to_string()
                } else if let Err(e) = policies::check_joining(member, &d1).await {
                    e.message
                } else {
                    statements.push((
                        "UPDATE users_organizations SET status = ?1, akey = ?2 WHERE uuid = ?3",
                        vec![db::val_i32(MEMBERSHIP_CONFIRMED), db::val(key), db::val(id)],
                    ));
                    done.push(id.to_string());
                    String::new()
                }
            }
            _ => "The invitation has not been accepted".to_string(),
        };
        results.push(bulk_result(id, &error));
    }
    db::batch(&d1, statements).await?;
    Actor::new(&req, env, &claims.sub).members(&d1, org_id, events::MEMBER_CONFIRMED, &done).await;
    list_of(results)
}

/// POST /api/organizations/{org}/users/reinvite and …/users/{id}/reinvite
pub async fn reinvite(mut req: Request, env: &Env, org_id: &str, member_id: Option<&str>) -> Result<Response> {
    let (claims, me, d1) = caller(&req, env, org_id).await?;
    require_admin(&me)?;
    let ids = match member_id {
        Some(id) => vec![id.to_string()],
        None => strings(&body(&mut req).await?["ids"]),
    };
    if !crate::mail::can_send(env) {
        return Err(Error::bad_request("Email is not configured on this server"));
    }
    let org = Organization::find_by_uuid(org_id, &d1).await?.ok_or_else(|| Error::not_found("Not found"))?;

    #[derive(Deserialize)]
    struct Invited {
        uuid: String,
        email: String,
    }
    let invited: Vec<Invited> = db::query_all(
        &d1,
        "SELECT uo.uuid, u.email FROM users_organizations uo JOIN users u ON u.uuid = uo.user_uuid
         WHERE uo.org_uuid = ?1 AND uo.status = ?2 AND uo.uuid IN (SELECT value FROM json_each(?3))",
        &[db::val(org_id), db::val_i32(MEMBERSHIP_INVITED), db::val(&json!(ids).to_string())],
    )
    .await?;

    let mut results = Vec::new();
    for id in ids.iter().take(MAX_BULK) {
        let error = match invited.iter().find(|i| &i.uuid == id) {
            Some(to) => {
                let token = crate::crypto::get_random_string_alphanum(32);
                crate::mail::send_org_invite(env, &to.email, &org.name, &claims.email, &token, org_id, id)
                    .await
                    .err()
                    .map(|e| e.message)
                    .unwrap_or_default()
            }
            None => "This member has no open invitation".to_string(),
        };
        results.push(bulk_result(id, &error));
    }
    match member_id {
        Some(_) => match results.first().and_then(|r| r["error"].as_str()).filter(|e| !e.is_empty()) {
            Some(error) => Err(Error::bad_request(error)),
            None => empty(),
        },
        None => list_of(results),
    }
}

#[derive(Clone, Copy)]
pub enum MemberAction {
    Remove,
    Revoke,
    Restore,
}

/// DELETE …/users, PUT …/users/revoke and …/users/restore, and the single-member forms.
pub async fn change_members(
    mut req: Request,
    env: &Env,
    org_id: &str,
    action: MemberAction,
    member_id: Option<&str>,
) -> Result<Response> {
    let (claims, me, d1) = caller(&req, env, org_id).await?;
    require_admin(&me)?;
    let ids = match member_id {
        Some(id) => vec![id.to_string()],
        None => strings(&body(&mut req).await?["ids"]),
    };
    if ids.len() > MAX_BULK {
        return Err(Error::bad_request(format!("Select at most {MAX_BULK} members at a time")));
    }
    let members = all_members(org_id, &d1).await?;
    let mut owners = members.iter().filter(|m| m.atype == MEMBERSHIP_OWNER && m.status == MEMBERSHIP_CONFIRMED).count();

    let mut results = Vec::new();
    let mut statements = Vec::new();
    for id in &ids {
        let error = match members.iter().find(|m| &m.uuid == id) {
            None => "Member not found",
            Some(m) if m.atype == MEMBERSHIP_OWNER && me.atype != MEMBERSHIP_OWNER => "Only owners can change owners",
            Some(m) if m.user_uuid == claims.sub && !matches!(action, MemberAction::Remove) => {
                "You cannot revoke or restore yourself"
            }
            Some(m) => {
                let last_owner = m.atype == MEMBERSHIP_OWNER && m.status == MEMBERSHIP_CONFIRMED && owners <= 1;
                match action {
                    MemberAction::Restore if m.status >= 0 => "This member is not revoked",
                    MemberAction::Restore => {
                        let mut restored = m.clone();
                        restored.status += REVOKED_OFFSET;
                        if policies::check_joining(&restored, &d1).await.is_err() {
                            "An organization policy does not allow restoring this member"
                        } else {
                            statements.push((
                                "UPDATE users_organizations SET status = status + 128 WHERE uuid = ?1 AND status < 0",
                                vec![db::val(id)],
                            ));
                            ""
                        }
                    }
                    _ if last_owner => "The organization needs at least one owner",
                    MemberAction::Revoke if m.status < 0 => "This member is already revoked",
                    MemberAction::Revoke => {
                        owners -= usize::from(m.atype == MEMBERSHIP_OWNER && m.status == MEMBERSHIP_CONFIRMED);
                        statements.push((
                            "UPDATE users_organizations SET status = status - 128 WHERE uuid = ?1 AND status >= 0",
                            vec![db::val(id)],
                        ));
                        ""
                    }
                    MemberAction::Remove => {
                        owners -= usize::from(m.atype == MEMBERSHIP_OWNER && m.status == MEMBERSHIP_CONFIRMED);
                        statements.push((
                            "DELETE FROM users_collections WHERE user_uuid = ?1
                             AND collection_uuid IN (SELECT uuid FROM collections WHERE org_uuid = ?2)",
                            vec![db::val(&m.user_uuid), db::val(org_id)],
                        ));
                        statements
                            .push(("DELETE FROM groups_users WHERE users_organizations_uuid = ?1", vec![db::val(id)]));
                        statements.push(("DELETE FROM users_organizations WHERE uuid = ?1", vec![db::val(id)]));
                        ""
                    }
                }
            }
        };
        results.push(bulk_result(id, error));
    }
    db::batch(&d1, statements).await?;
    let done: Vec<String> =
        results.iter().filter(|r| r["error"] == "").filter_map(|r| r["id"].as_str().map(str::to_string)).collect();
    let kind = match action {
        MemberAction::Remove => events::MEMBER_REMOVED,
        MemberAction::Revoke => events::MEMBER_REVOKED,
        MemberAction::Restore => events::MEMBER_RESTORED,
    };
    Actor::new(&req, env, &claims.sub).members(&d1, org_id, kind, &done).await;
    match member_id {
        Some(_) => match results.first().and_then(|r| r["error"].as_str()).filter(|e| !e.is_empty()) {
            Some(error) => Err(Error::bad_request(error)),
            None => empty(),
        },
        None => list_of(results),
    }
}

/// DELETE /api/organizations/{org}/collections with {ids}
pub async fn delete_collections(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (claims, _, d1) = caller(&req, env, org_id).await?;
    let ids = strings(&body(&mut req).await?["ids"]);
    let mine = access::collections(&claims.sub, Some(org_id), &d1).await?;
    if !ids.iter().all(|id| mine.iter().any(|c| &c.uuid == id && c.manage != 0)) {
        return Err(Error::not_found("Collection not found"));
    }
    let deleted = ids.clone();
    let ids = json!(ids).to_string();
    let statements = [
        "DELETE FROM users_collections WHERE collection_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM collections_groups WHERE collections_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM ciphers_collections WHERE collection_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM collections WHERE uuid IN (SELECT value FROM json_each(?1))",
    ]
    .map(|sql| (sql, vec![db::val(&ids)]));
    db::batch(&d1, statements.to_vec()).await?;
    Actor::new(&req, env, &claims.sub).collections(&d1, org_id, events::COLLECTION_DELETED, &deleted).await;
    empty()
}

/// POST /api/ciphers/bulk-collections: add items to, or take them out of, collections.
pub async fn bulk_collections(mut req: Request, env: &Env) -> Result<Response> {
    let claims = auth::get_auth_user(&req, &domain(env), env)?;
    let d1 = d1(env)?;
    let data = body(&mut req).await?;
    let org_id = data["organizationId"].as_str().ok_or_else(|| Error::bad_request("organizationId required"))?;
    let collections = strings(&data["collectionIds"]);
    let mine = access::collections(&claims.sub, Some(org_id), &d1).await?;
    let writable = |id: &String| mine.iter().any(|c| &c.uuid == id && c.assigned != 0 && c.read_only == 0);
    if collections.is_empty() || !collections.iter().all(writable) {
        return Err(Error::not_found("Collection not found"));
    }

    let ciphers = strings(&data["cipherIds"]);
    let ids = json!(ciphers).to_string();
    let allowed: Vec<Value> = db::query_all(
        &d1,
        &format!(
            "SELECT uuid FROM ciphers WHERE organization_uuid = ?1
             AND uuid IN (SELECT value FROM json_each(?2)) AND {}",
            cipher_filter("?3", Level::Write)
        ),
        &[db::val(org_id), db::val(&ids), db::val(&claims.sub)],
    )
    .await?;
    if allowed.len() != ciphers.len() {
        return Err(Error::not_found("Item not found"));
    }

    let sql = if data["removeCollections"].as_bool() == Some(true) {
        "DELETE FROM ciphers_collections WHERE cipher_uuid IN (SELECT value FROM json_each(?1))
         AND collection_uuid IN (SELECT value FROM json_each(?2))"
    } else {
        "INSERT OR IGNORE INTO ciphers_collections (cipher_uuid, collection_uuid)
         SELECT c.value, k.value FROM json_each(?1) c, json_each(?2) k"
    };
    db::batch(
        &d1,
        vec![
            (sql, vec![db::val(&ids), db::val(&json!(collections).to_string())]),
            (
                "UPDATE ciphers SET updated_at = ?1 WHERE uuid IN (SELECT value FROM json_each(?2))",
                vec![db::val(&util::now_utc()), db::val(&ids)],
            ),
        ],
    )
    .await?;
    Actor::new(&req, env, &claims.sub).ciphers(&d1, events::CIPHER_COLLECTIONS, &ids).await;
    empty()
}

/// POST /api/ciphers/import-organization?organizationId=…
pub async fn import(mut req: Request, env: &Env) -> Result<Response> {
    let org_id = req
        .url()?
        .query_pairs()
        .find(|(k, _)| k == "organizationId")
        .map(|(_, v)| v.to_string())
        .ok_or_else(|| Error::bad_request("organizationId required"))?;
    let (claims, me, d1) = caller(&req, env, &org_id).await?;
    if me.access_all == 0 {
        require_admin(&me)?;
    }
    let data = body(&mut req).await?;
    let existing = access::collections(&claims.sub, Some(&org_id), &d1).await?;

    let now = util::now_utc();
    let mut statements = Vec::new();
    let mut collections = Vec::new();
    for collection in data["collections"].as_array().into_iter().flatten() {
        // A collection of this organization is reused; anything else is created.
        let reused = collection["id"].as_str().filter(|id| existing.iter().any(|c| c.uuid == *id));
        let id = match reused {
            Some(id) => id.to_string(),
            None => {
                let name = collection["name"].as_str().ok_or_else(|| Error::bad_request("collection name required"))?;
                let id = util::get_uuid();
                statements.push((
                    "INSERT INTO collections (uuid, org_uuid, name, external_id) VALUES (?1, ?2, ?3, NULL)",
                    vec![db::val(&id), db::val(&org_id), db::val(name)],
                ));
                id
            }
        };
        collections.push(id);
    }

    let mut ids = Vec::new();
    for item in data["ciphers"].as_array().into_iter().flatten() {
        let mut cipher = Cipher::new(0, String::new());
        crate::api::ciphers::apply_cipher_data(&mut cipher, item)?;
        cipher.organization_uuid = Some(org_id.clone());
        cipher.updated_at.clone_from(&now);
        statements.push(cipher.save_statement());
        ids.push(cipher.uuid);
    }

    for relation in data["collectionRelationships"].as_array().into_iter().flatten() {
        let cipher = relation["key"].as_u64().and_then(|i| ids.get(i as usize));
        let collection = relation["value"].as_u64().and_then(|i| collections.get(i as usize));
        if let (Some(cipher), Some(collection)) = (cipher, collection) {
            statements.push((
                "INSERT OR IGNORE INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES (?1, ?2)",
                vec![db::val(cipher), db::val(collection)],
            ));
        }
    }

    db::batch(&d1, statements).await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.ciphers(&d1, events::CIPHER_CREATED, &json!(ids).to_string()).await;
    empty()
}
