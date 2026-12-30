//! Organization members and collections.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::access::{self, CollectionAccess};
use crate::api::events::{self, Actor};
use crate::api::groups;
use crate::api::vault::{d1, domain};
use crate::auth::{self, LoginJwtClaims};
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{
    client_type, Membership, Organization, MEMBERSHIP_ACCEPTED, MEMBERSHIP_ADMIN, MEMBERSHIP_CONFIRMED,
    MEMBERSHIP_INVITED, MEMBERSHIP_MANAGER, MEMBERSHIP_OWNER, MEMBERSHIP_USER,
};
use crate::util;

fn respond(value: &Value) -> Result<Response> {
    Response::from_json(value).map_err(|e| Error::internal(e.to_string()))
}

fn list_of(data: Vec<Value>) -> Result<Response> {
    respond(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))
}

fn empty() -> Result<Response> {
    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

async fn body(req: &mut Request) -> Result<Value> {
    req.json().await.map_err(|e| Error::bad_request(e.to_string()))
}

/// The caller and their confirmed membership.
async fn member(req: &Request, env: &Env, org_id: &str) -> Result<(LoginJwtClaims, Membership, D1Database)> {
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

fn is_admin(m: &Membership) -> bool {
    m.atype == MEMBERSHIP_OWNER || m.atype == MEMBERSHIP_ADMIN
}

fn require_admin(m: &Membership) -> Result<()> {
    if is_admin(m) {
        Ok(())
    } else {
        Err(Error::unauthorized("Only owners and admins can do this"))
    }
}

/// Manager and up.
fn require_manager(m: &Membership) -> Result<()> {
    if is_admin(m) || m.atype == MEMBERSHIP_MANAGER {
        Ok(())
    } else {
        Err(Error::unauthorized("Insufficient permissions"))
    }
}

async fn target(member_id: &str, org_id: &str, d1: &D1Database) -> Result<Membership> {
    db::query_one(
        d1,
        "SELECT * FROM users_organizations WHERE uuid = ?1 AND org_uuid = ?2",
        &[db::val(member_id), db::val(org_id)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Member not found"))
}

/// Refuse to remove or demote the only confirmed owner.
async fn keep_an_owner(m: &Membership, d1: &D1Database) -> Result<()> {
    if m.atype != MEMBERSHIP_OWNER || m.status != MEMBERSHIP_CONFIRMED {
        return Ok(());
    }
    let owners: Vec<Membership> = db::query_all(
        d1,
        "SELECT * FROM users_organizations WHERE org_uuid = ?1 AND atype = 0 AND status = 2",
        &[db::val(&m.org_uuid)],
    )
    .await?;
    if owners.len() <= 1 {
        return Err(Error::bad_request("The organization needs at least one owner"));
    }
    Ok(())
}

/// Role and full-access flag from an invite or edit request.
fn requested_role(data: &Value) -> Result<(i32, bool)> {
    let raw = data["type"].as_i64().or_else(|| data["type"].as_str().and_then(|s| s.parse().ok()));
    let atype = match raw {
        None => MEMBERSHIP_USER,
        Some(0) => MEMBERSHIP_OWNER,
        Some(1) => MEMBERSHIP_ADMIN,
        Some(2) => MEMBERSHIP_USER,
        // Current clients call a manager a "custom" member.
        Some(3 | 4) => MEMBERSHIP_MANAGER,
        Some(_) => return Err(Error::bad_request("Invalid member type")),
    };
    let permissions = &data["permissions"];
    let all_collections = atype == MEMBERSHIP_MANAGER
        && ["createNewCollections", "editAnyCollection", "deleteAnyCollection"]
            .iter()
            .all(|p| permissions[*p].as_bool() == Some(true));
    let access_all = matches!(atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN)
        || all_collections
        || data["accessAll"].as_bool() == Some(true);
    Ok((atype, access_all))
}

/// `[{id, readOnly, hidePasswords, manage}]` normalized to a JSON array for `json_each`.
fn grants(value: &Value) -> String {
    let list: Vec<Value> = value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| {
            Some(json!({
                "id": g["id"].as_str()?,
                "ro": g["readOnly"].as_bool().unwrap_or(false) as i32,
                "hp": g["hidePasswords"].as_bool().unwrap_or(false) as i32,
                "mg": g["manage"].as_bool().unwrap_or(false) as i32,
            }))
        })
        .collect();
    Value::Array(list).to_string()
}

/// Give a user the listed collections of this organization; ids of other organizations are ignored.
const GRANT_COLLECTIONS: &str = "INSERT OR REPLACE INTO users_collections
     (user_uuid, collection_uuid, read_only, hide_passwords, manage)
     SELECT ?1, c.uuid, json_extract(g.value, '$.ro'), json_extract(g.value, '$.hp'), json_extract(g.value, '$.mg')
     FROM json_each(?2) g JOIN collections c ON c.uuid = json_extract(g.value, '$.id') AND c.org_uuid = ?3";

/// Give the listed members (membership ids) access to one collection.
const GRANT_MEMBERS: &str = "INSERT OR REPLACE INTO users_collections
     (user_uuid, collection_uuid, read_only, hide_passwords, manage)
     SELECT uo.user_uuid, ?1, json_extract(g.value, '$.ro'), json_extract(g.value, '$.hp'), json_extract(g.value, '$.mg')
     FROM json_each(?2) g JOIN users_organizations uo ON uo.uuid = json_extract(g.value, '$.id') AND uo.org_uuid = ?3";

/// Give the listed groups access to one collection.
const GRANT_GROUPS: &str = "INSERT OR REPLACE INTO collections_groups
     (collections_uuid, groups_uuid, read_only, hide_passwords, manage)
     SELECT ?1, g.uuid, json_extract(j.value, '$.ro'), json_extract(j.value, '$.hp'), json_extract(j.value, '$.mg')
     FROM json_each(?2) j JOIN groups g ON g.uuid = json_extract(j.value, '$.id') AND g.organizations_uuid = ?3";

const REVOKE_ORG_COLLECTIONS: &str = "DELETE FROM users_collections WHERE user_uuid = ?1
     AND collection_uuid IN (SELECT uuid FROM collections WHERE org_uuid = ?2)";

// ============================================================================
// Members
// ============================================================================

#[derive(Deserialize)]
struct MemberRow {
    uuid: String,
    user_uuid: String,
    atype: i32,
    status: i32,
    access_all: i32,
    name: String,
    email: String,
    two_factor: i32,
    groups: Option<String>,
}

#[derive(Deserialize)]
struct GrantRow {
    member_uuid: String,
    collection_uuid: String,
    read_only: i32,
    hide_passwords: i32,
    manage: i32,
}

const MEMBERS: &str = "SELECT uo.uuid, uo.user_uuid, uo.atype, uo.status, uo.access_all, u.name, u.email,
         EXISTS (SELECT 1 FROM twofactor t WHERE t.user_uuid = uo.user_uuid AND t.enabled = 1 AND t.atype < 1000)
             AS two_factor,
         (SELECT json_group_array(gu.groups_uuid) FROM groups_users gu WHERE gu.users_organizations_uuid = uo.uuid)
             AS groups
     FROM users_organizations uo JOIN users u ON u.uuid = uo.user_uuid WHERE uo.org_uuid = ?1";

/// Every direct collection grant in an organization, keyed by membership.
async fn org_grants(org_id: &str, d1: &D1Database) -> Result<Vec<GrantRow>> {
    db::query_all(
        d1,
        "SELECT uo.uuid AS member_uuid, uc.collection_uuid, uc.read_only, uc.hide_passwords, uc.manage
         FROM users_collections uc
         JOIN collections c ON c.uuid = uc.collection_uuid AND c.org_uuid = ?1
         JOIN users_organizations uo ON uo.org_uuid = ?1 AND uo.user_uuid = uc.user_uuid",
        &[db::val(org_id)],
    )
    .await
}

fn grant_json(id: &str, g: &GrantRow) -> Value {
    json!({
        "id": id,
        "readOnly": g.read_only != 0,
        "hidePasswords": g.hide_passwords != 0,
        "manage": g.manage != 0,
    })
}

fn member_json(m: &MemberRow, org_id: &str, grants: &[GrantRow]) -> Value {
    let collections: Vec<Value> =
        grants.iter().filter(|g| g.member_uuid == m.uuid).map(|g| grant_json(&g.collection_uuid, g)).collect();
    let custom_all = m.atype == MEMBERSHIP_MANAGER && m.access_all != 0;
    json!({
        "id": m.uuid,
        "userId": m.user_uuid,
        "organizationId": org_id,
        "name": m.name,
        "email": m.email,
        "type": client_type(m.atype),
        "status": m.status.max(-1),
        "accessAll": m.access_all != 0,
        "permissions": {
            "createNewCollections": custom_all,
            "editAnyCollection": custom_all,
            "deleteAnyCollection": custom_all,
        },
        "twoFactorEnabled": m.two_factor != 0,
        "resetPasswordEnrolled": false,
        "hasMasterPassword": true,
        "usesKeyConnector": false,
        "externalId": Value::Null,
        "collections": collections,
        "groups": m.groups.as_deref().and_then(|g| serde_json::from_str::<Value>(g).ok()).unwrap_or_else(|| json!([])),
        "object": "organizationUserUserDetails",
    })
}

/// GET /api/organizations/:org_id/users
pub async fn get_members(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (_, caller, d1) = member(&req, env, org_id).await?;
    require_manager(&caller)?;
    let members: Vec<MemberRow> = db::query_all(&d1, MEMBERS, &[db::val(org_id)]).await?;
    let grants = org_grants(org_id, &d1).await?;
    list_of(members.iter().map(|m| member_json(m, org_id, &grants)).collect())
}

/// GET /api/organizations/:org_id/users/mini-details (any member, no access details)
pub async fn mini_details(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (_, _, d1) = member(&req, env, org_id).await?;
    let members: Vec<MemberRow> = db::query_all(&d1, MEMBERS, &[db::val(org_id)]).await?;
    list_of(
        members
            .iter()
            .map(|m| {
                json!({
                    "id": m.uuid,
                    "userId": m.user_uuid,
                    "name": m.name,
                    "email": m.email,
                    "type": client_type(m.atype),
                    "status": m.status,
                    "object": "organizationUserUserMiniDetails",
                })
            })
            .collect(),
    )
}

/// GET /api/organizations/:org_id/users/:member_id
pub async fn get_member(req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (_, caller, d1) = member(&req, env, org_id).await?;
    require_admin(&caller)?;
    let row: MemberRow =
        db::query_one(&d1, &format!("{MEMBERS} AND uo.uuid = ?2"), &[db::val(org_id), db::val(member_id)])
            .await?
            .ok_or_else(|| Error::not_found("Member not found"))?;
    let grants = org_grants(org_id, &d1).await?;
    let mut json = member_json(&row, org_id, &grants);
    json["object"] = json!("organizationUserDetails");
    respond(&json)
}

/// PUT/POST /api/organizations/:org_id/users/:member_id
pub async fn edit_member(mut req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    require_admin(&caller)?;
    let data = body(&mut req).await?;
    let (atype, access_all) = requested_role(&data)?;
    let mut edited = target(member_id, org_id, &d1).await?;
    if (edited.atype == MEMBERSHIP_OWNER || atype == MEMBERSHIP_OWNER) && caller.atype != MEMBERSHIP_OWNER {
        return Err(Error::unauthorized("Only owners can manage owners"));
    }
    if atype != MEMBERSHIP_OWNER {
        keep_an_owner(&edited, &d1).await?;
    }
    edited.atype = atype;

    let mut statements = vec![
        (
            "UPDATE users_organizations SET atype = ?1, access_all = ?2 WHERE uuid = ?3",
            vec![db::val_i32(edited.atype), db::val_i32(access_all as i32), db::val(member_id)],
        ),
        (REVOKE_ORG_COLLECTIONS, vec![db::val(&edited.user_uuid), db::val(org_id)]),
    ];
    if !access_all {
        statements.push((
            GRANT_COLLECTIONS,
            vec![db::val(&edited.user_uuid), db::val(&grants(&data["collections"])), db::val(org_id)],
        ));
    }
    if data["groups"].is_array() {
        statements.extend(groups::assign_to_groups(org_id, member_id, &data["groups"].to_string()));
    }
    db::batch(&d1, statements).await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.members(&d1, org_id, events::MEMBER_UPDATED, &[member_id.to_string()]).await;
    empty()
}

/// POST /api/organizations/:org_id/users/invite
pub async fn invite_member(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    require_admin(&caller)?;
    let data = body(&mut req).await?;
    let (atype, access_all) = requested_role(&data)?;
    if atype == MEMBERSHIP_OWNER && caller.atype != MEMBERSHIP_OWNER {
        return Err(Error::unauthorized("Only owners can invite owners"));
    }
    let emails: Vec<String> = data["emails"]
        .as_array()
        .ok_or_else(|| Error::bad_request("emails required"))?
        .iter()
        .filter_map(|e| e.as_str())
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .collect();

    // Without mail there is no link to click, so a registered user counts as having accepted.
    let mail = crate::mail::can_send(env);
    let status = if mail {
        MEMBERSHIP_INVITED
    } else {
        MEMBERSHIP_ACCEPTED
    };
    let org =
        Organization::find_by_uuid(org_id, &d1).await?.ok_or_else(|| Error::not_found("Organization not found"))?;
    let grants = grants(&data["collections"]);

    let mut invited = Vec::new();
    for email in &emails {
        let user = crate::models::User::find_by_email(email, &d1)
            .await?
            .ok_or_else(|| Error::bad_request(format!("{email} must create an account on this server first")))?;
        let existing: Option<Membership> = db::query_one(
            &d1,
            "SELECT * FROM users_organizations WHERE org_uuid = ?1 AND user_uuid = ?2",
            &[db::val(org_id), db::val(&user.uuid)],
        )
        .await?;
        if existing.is_some() {
            continue;
        }

        let membership = Membership {
            uuid: util::get_uuid(),
            user_uuid: user.uuid.clone(),
            org_uuid: org_id.to_string(),
            invited_by_email: Some(claims.email.clone()),
            access_all: access_all as i32,
            akey: String::new(),
            status,
            atype,
            reset_password_key: None,
            external_id: None,
        };
        membership.save(&d1).await?;
        if data["groups"].is_array() {
            db::batch(&d1, groups::assign_to_groups(org_id, &membership.uuid, &data["groups"].to_string())).await?;
        }
        invited.push(membership.uuid.clone());
        if !access_all {
            db::execute(&d1, GRANT_COLLECTIONS, &[db::val(&user.uuid), db::val(&grants), db::val(org_id)]).await?;
        }
        if mail {
            // Accepting requires being logged in as the invited user; the link only needs a non-empty token.
            let token = crate::crypto::get_random_string_alphanum(32);
            let _ =
                crate::mail::send_org_invite(env, email, &org.name, &claims.email, &token, org_id, &membership.uuid)
                    .await;
        }
    }
    Actor::new(&req, env, &claims.sub).members(&d1, org_id, events::MEMBER_INVITED, &invited).await;
    empty()
}

/// POST /api/organizations/:org_id/users/:member_id/accept
pub async fn accept_invite(req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let claims = auth::get_auth_user(&req, &domain(env), env)?;
    db::execute(
        &d1(env)?,
        "UPDATE users_organizations SET status = ?1 WHERE uuid = ?2 AND org_uuid = ?3 AND status = ?4 AND user_uuid = ?5",
        &[
            db::val_i32(MEMBERSHIP_ACCEPTED),
            db::val(member_id),
            db::val(org_id),
            db::val_i32(MEMBERSHIP_INVITED),
            db::val(&claims.sub),
        ],
    )
    .await?;
    empty()
}

/// POST /api/organizations/:org_id/users/:member_id/confirm
pub async fn confirm_member(mut req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    require_admin(&caller)?;
    let data = body(&mut req).await?;
    let key = data["key"].as_str().filter(|k| !k.is_empty()).ok_or_else(|| Error::bad_request("key required"))?;
    let confirmed = target(member_id, org_id, &d1).await?;
    if confirmed.status != MEMBERSHIP_ACCEPTED {
        return Err(Error::bad_request("The invitation has not been accepted"));
    }
    if confirmed.atype == MEMBERSHIP_OWNER && caller.atype != MEMBERSHIP_OWNER {
        return Err(Error::unauthorized("Only owners can confirm owners"));
    }
    crate::api::policies::check_joining(&confirmed, &d1).await?;
    db::execute(
        &d1,
        "UPDATE users_organizations SET status = ?1, akey = ?2 WHERE uuid = ?3",
        &[db::val_i32(MEMBERSHIP_CONFIRMED), db::val(key), db::val(member_id)],
    )
    .await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.members(&d1, org_id, events::MEMBER_CONFIRMED, &[member_id.to_string()]).await;
    empty()
}

async fn remove(m: &Membership, d1: &D1Database) -> Result<()> {
    keep_an_owner(m, d1).await?;
    db::batch(
        d1,
        vec![
            (REVOKE_ORG_COLLECTIONS, vec![db::val(&m.user_uuid), db::val(&m.org_uuid)]),
            ("DELETE FROM groups_users WHERE users_organizations_uuid = ?1", vec![db::val(&m.uuid)]),
            ("DELETE FROM users_organizations WHERE uuid = ?1", vec![db::val(&m.uuid)]),
        ],
    )
    .await
}

/// DELETE /api/organizations/:org_id/users/:member_id
pub async fn delete_member(req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    require_admin(&caller)?;
    let removed = target(member_id, org_id, &d1).await?;
    if removed.atype == MEMBERSHIP_OWNER && caller.atype != MEMBERSHIP_OWNER {
        return Err(Error::unauthorized("Only owners can remove owners"));
    }
    remove(&removed, &d1).await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.members(&d1, org_id, events::MEMBER_REMOVED, &[member_id.to_string()]).await;
    empty()
}

/// POST /api/organizations/:org_id/leave
pub async fn leave(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (_, caller, d1) = member(&req, env, org_id).await?;
    remove(&caller, &d1).await?;
    empty()
}

// ============================================================================
// Collections
// ============================================================================

/// The caller must manage this collection of this organization.
async fn managed(user_uuid: &str, org_id: &str, col_id: &str, d1: &D1Database) -> Result<CollectionAccess> {
    access::collections(user_uuid, Some(org_id), d1)
        .await?
        .into_iter()
        .find(|c| c.uuid == col_id && c.manage != 0)
        .ok_or_else(|| Error::not_found("Collection not found"))
}

/// Members with access to a collection: direct grants plus everyone with full access.
fn collection_users(col_id: &str, grants: &[GrantRow], members: &[MemberRow]) -> Vec<Value> {
    let full = |m: &MemberRow| m.access_all != 0 || matches!(m.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN);
    let by_id: HashMap<&str, &MemberRow> = members.iter().map(|m| (m.uuid.as_str(), m)).collect();
    let mut users: Vec<Value> = grants
        .iter()
        .filter(|g| g.collection_uuid == col_id && by_id.get(g.member_uuid.as_str()).is_some_and(|m| !full(m)))
        .map(|g| grant_json(&g.member_uuid, g))
        .collect();
    users.extend(
        members
            .iter()
            .filter(|m| m.status == MEMBERSHIP_CONFIRMED && full(m))
            .map(|m| json!({"id": m.uuid, "readOnly": false, "hidePasswords": false, "manage": true})),
    );
    users
}

/// GET /api/organizations/:org_id/collections
pub async fn get_collections(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    let everything = require_manager(&caller).is_ok();
    let collections = access::collections(&claims.sub, Some(org_id), &d1).await?;
    list_of(collections.iter().filter(|c| everything || c.assigned != 0).map(CollectionAccess::to_json).collect())
}

/// GET /api/organizations/:org_id/collections/details and /collections/:col_id/details
pub async fn collection_details(req: Request, env: &Env, org_id: &str, only: Option<&str>) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    let admin = is_admin(&caller);
    let collections = access::collections(&claims.sub, Some(org_id), &d1).await?;
    let members: Vec<MemberRow> = db::query_all(&d1, MEMBERS, &[db::val(org_id)]).await?;
    let grants = org_grants(org_id, &d1).await?;
    let group_grants: Vec<GrantRow> = db::query_all(
        &d1,
        "SELECT cg.groups_uuid AS member_uuid, cg.collections_uuid AS collection_uuid,
                cg.read_only, cg.hide_passwords, cg.manage
         FROM collections_groups cg JOIN groups g ON g.uuid = cg.groups_uuid WHERE g.organizations_uuid = ?1",
        &[db::val(org_id)],
    )
    .await?;

    let mut data: Vec<Value> = collections
        .iter()
        .filter(|c| only.is_none_or(|id| c.uuid == id))
        .filter(|c| admin || c.manage != 0 || (caller.atype == MEMBERSHIP_MANAGER && c.assigned != 0))
        .map(|c| {
            let mut json = c.to_json();
            json["assigned"] = json!(c.assigned != 0);
            json["users"] = json!(collection_users(&c.uuid, &grants, &members));
            json["groups"] = group_grants
                .iter()
                .filter(|g| g.collection_uuid == c.uuid)
                .map(|g| grant_json(&g.member_uuid, g))
                .collect();
            json["unmanaged"] = json!(false);
            json["object"] = json!("collectionAccessDetails");
            json
        })
        .collect();

    match only {
        Some(_) => respond(&data.pop().ok_or_else(|| Error::not_found("Collection not found"))?),
        None => list_of(data),
    }
}

/// GET /api/organizations/:org_id/collections/:col_id/users
pub async fn get_collection_users(req: Request, env: &Env, org_id: &str, col_id: &str) -> Result<Response> {
    let (claims, _, d1) = member(&req, env, org_id).await?;
    managed(&claims.sub, org_id, col_id, &d1).await?;
    let members: Vec<MemberRow> = db::query_all(&d1, MEMBERS, &[db::val(org_id)]).await?;
    let grants = org_grants(org_id, &d1).await?;
    respond(&json!(collection_users(col_id, &grants, &members)))
}

/// POST /api/organizations/:org_id/collections
pub async fn create_collection(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    if !is_admin(&caller) && caller.access_all == 0 {
        return Err(Error::unauthorized("Insufficient permissions"));
    }
    let data = body(&mut req).await?;
    let name = data["name"].as_str().ok_or_else(|| Error::bad_request("name required"))?;
    let uuid = util::get_uuid();
    let external_id = data["externalId"].as_str().filter(|e| !e.is_empty()).map(str::to_string);
    db::batch(
        &d1,
        vec![
            (
                "INSERT INTO collections (uuid, org_uuid, name, external_id) VALUES (?1, ?2, ?3, ?4)",
                vec![db::val(&uuid), db::val(org_id), db::val(name), db::val_opt(&external_id)],
            ),
            (GRANT_MEMBERS, vec![db::val(&uuid), db::val(&grants(&data["users"])), db::val(org_id)]),
            (GRANT_GROUPS, vec![db::val(&uuid), db::val(&grants(&data["groups"])), db::val(org_id)]),
        ],
    )
    .await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.collections(&d1, org_id, events::COLLECTION_CREATED, std::slice::from_ref(&uuid)).await;
    respond(&managed(&claims.sub, org_id, &uuid, &d1).await?.to_json())
}

/// PUT/POST /api/organizations/:org_id/collections/:col_id
pub async fn update_collection(mut req: Request, env: &Env, org_id: &str, col_id: &str) -> Result<Response> {
    let (claims, _, d1) = member(&req, env, org_id).await?;
    let mut collection = managed(&claims.sub, org_id, col_id, &d1).await?;
    let data = body(&mut req).await?;
    collection.name = data["name"].as_str().ok_or_else(|| Error::bad_request("name required"))?.to_string();
    collection.external_id = data["externalId"].as_str().filter(|e| !e.is_empty()).map(str::to_string);

    let mut statements = vec![(
        "UPDATE collections SET name = ?1, external_id = ?2 WHERE uuid = ?3 AND org_uuid = ?4",
        vec![db::val(&collection.name), db::val_opt(&collection.external_id), db::val(col_id), db::val(org_id)],
    )];
    if data["users"].is_array() {
        statements.push(("DELETE FROM users_collections WHERE collection_uuid = ?1", vec![db::val(col_id)]));
        statements.push((GRANT_MEMBERS, vec![db::val(col_id), db::val(&grants(&data["users"])), db::val(org_id)]));
    }
    if data["groups"].is_array() {
        statements.push(("DELETE FROM collections_groups WHERE collections_uuid = ?1", vec![db::val(col_id)]));
        statements.push((GRANT_GROUPS, vec![db::val(col_id), db::val(&grants(&data["groups"])), db::val(org_id)]));
    }
    db::batch(&d1, statements).await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.collections(&d1, org_id, events::COLLECTION_UPDATED, &[col_id.to_string()]).await;
    respond(&collection.to_json())
}

/// DELETE /api/organizations/:org_id/collections/:col_id
pub async fn delete_collection(req: Request, env: &Env, org_id: &str, col_id: &str) -> Result<Response> {
    let (claims, caller, d1) = member(&req, env, org_id).await?;
    if !is_admin(&caller) && caller.access_all == 0 {
        return Err(Error::unauthorized("Insufficient permissions"));
    }
    // Also proves the collection belongs to this organization.
    managed(&claims.sub, org_id, col_id, &d1).await?;
    db::batch(
        &d1,
        [
            "DELETE FROM ciphers_collections WHERE collection_uuid = ?1",
            "DELETE FROM users_collections WHERE collection_uuid = ?1",
            "DELETE FROM collections_groups WHERE collections_uuid = ?1",
            "DELETE FROM collections WHERE uuid = ?1",
        ]
        .into_iter()
        .map(|s| (s, vec![db::val(col_id)]))
        .collect(),
    )
    .await?;
    let actor = Actor::new(&req, env, &claims.sub);
    actor.collections(&d1, org_id, events::COLLECTION_DELETED, &[col_id.to_string()]).await;
    empty()
}
