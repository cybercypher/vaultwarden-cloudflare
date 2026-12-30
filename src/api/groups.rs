//! Groups of organization members. A group hands its collections to everyone in it.

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::api::events::{self, Actor};
use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{
    Membership, MEMBERSHIP_ADMIN, MEMBERSHIP_CONFIRMED, MEMBERSHIP_MANAGER, MEMBERSHIP_OWNER,
};
use crate::util;

#[derive(Deserialize)]
struct Group {
    uuid: String,
    organizations_uuid: String,
    name: String,
    access_all: i32,
    external_id: Option<String>,
}

#[derive(Deserialize)]
struct Grant {
    groups_uuid: String,
    collections_uuid: String,
    read_only: i32,
    hide_passwords: i32,
    manage: i32,
}

impl Group {
    fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "organizationId": self.organizations_uuid,
            "name": self.name,
            "accessAll": self.access_all != 0,
            "externalId": self.external_id,
            "object": "group",
        })
    }

    fn details(&self, grants: &[Grant]) -> Value {
        let collections: Vec<Value> = grants
            .iter()
            .filter(|g| g.groups_uuid == self.uuid)
            .map(|g| {
                json!({"id": g.collections_uuid, "readOnly": g.read_only != 0,
                       "hidePasswords": g.hide_passwords != 0, "manage": g.manage != 0})
            })
            .collect();
        let mut json = self.to_json();
        json["collections"] = Value::Array(collections);
        json["object"] = json!("groupDetails");
        json
    }
}

fn respond(value: &Value) -> Result<Response> {
    Ok(Response::from_json(value)?)
}

fn list_of(data: Vec<Value>) -> Result<Response> {
    respond(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))
}

async fn body(req: &mut Request) -> Result<Value> {
    req.json().await.map_err(|e| Error::bad_request(e.to_string()))
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect()
}

/// Owners and admins change groups; managers may look at them.
async fn caller(req: &Request, env: &Env, org_id: &str, change: bool) -> Result<(Actor, D1Database)> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    let member: Option<Membership> = db::query_one(
        &d1,
        "SELECT * FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = ?3",
        &[db::val(&claims.sub), db::val(org_id), db::val_i32(MEMBERSHIP_CONFIRMED)],
    )
    .await?;
    let allowed = member.is_some_and(|m| {
        matches!(m.atype, MEMBERSHIP_OWNER | MEMBERSHIP_ADMIN) || (!change && m.atype == MEMBERSHIP_MANAGER)
    });
    if !allowed {
        return Err(Error::unauthorized("Insufficient permissions"));
    }
    Ok((Actor::new(req, env, &claims.sub), d1))
}

async fn find(org_id: &str, group_id: &str, d1: &D1Database) -> Result<Group> {
    db::query_one(
        d1,
        "SELECT * FROM groups WHERE uuid = ?1 AND organizations_uuid = ?2",
        &[db::val(group_id), db::val(org_id)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Group not found"))
}

async fn all(org_id: &str, d1: &D1Database) -> Result<Vec<Group>> {
    db::query_all(d1, "SELECT * FROM groups WHERE organizations_uuid = ?1", &[db::val(org_id)]).await
}

async fn grants(org_id: &str, d1: &D1Database) -> Result<Vec<Grant>> {
    db::query_all(
        d1,
        "SELECT cg.* FROM collections_groups cg JOIN groups g ON g.uuid = cg.groups_uuid
         WHERE g.organizations_uuid = ?1",
        &[db::val(org_id)],
    )
    .await
}

/// Give a group these collections. Ids from other organizations are ignored.
const SET_COLLECTIONS: &str = "INSERT OR REPLACE INTO collections_groups
     (collections_uuid, groups_uuid, read_only, hide_passwords, manage)
     SELECT c.uuid, ?1, COALESCE(json_extract(j.value, '$.readOnly'), 0),
            COALESCE(json_extract(j.value, '$.hidePasswords'), 0), COALESCE(json_extract(j.value, '$.manage'), 0)
     FROM json_each(?2) j JOIN collections c ON c.uuid = json_extract(j.value, '$.id') AND c.org_uuid = ?3";

/// Put these members (membership ids) into a group. Ids from other organizations are ignored.
const SET_MEMBERS: &str = "INSERT OR IGNORE INTO groups_users (groups_uuid, users_organizations_uuid)
     SELECT ?1, uuid FROM users_organizations WHERE org_uuid = ?3 AND uuid IN (SELECT value FROM json_each(?2))";

/// GET /api/organizations/{org}/groups and …/groups/details
pub async fn list(req: Request, env: &Env, org_id: &str, details: bool) -> Result<Response> {
    let (_, d1) = caller(&req, env, org_id, false).await?;
    let groups = all(org_id, &d1).await?;
    if details {
        let grants = grants(org_id, &d1).await?;
        list_of(groups.iter().map(|g| g.details(&grants)).collect())
    } else {
        list_of(groups.iter().map(Group::to_json).collect())
    }
}

/// GET /api/organizations/{org}/groups/{id} and …/details
pub async fn get(req: Request, env: &Env, org_id: &str, group_id: &str) -> Result<Response> {
    let (_, d1) = caller(&req, env, org_id, false).await?;
    let group = find(org_id, group_id, &d1).await?;
    respond(&group.details(&grants(org_id, &d1).await?))
}

/// POST /api/organizations/{org}/groups and PUT …/groups/{id}
pub async fn save(mut req: Request, env: &Env, org_id: &str, group_id: Option<&str>) -> Result<Response> {
    let (actor, d1) = caller(&req, env, org_id, true).await?;
    let data = body(&mut req).await?;
    let name = data["name"].as_str().filter(|n| !n.is_empty()).ok_or_else(|| Error::bad_request("name required"))?;

    let now = util::now_utc();
    let uuid = match group_id {
        Some(id) => find(org_id, id, &d1).await?.uuid,
        None => util::get_uuid(),
    };
    let group = Group {
        uuid: uuid.clone(),
        organizations_uuid: org_id.to_string(),
        name: name.to_string(),
        access_all: i32::from(data["accessAll"].as_bool() == Some(true)),
        external_id: data["externalId"].as_str().filter(|e| !e.is_empty()).map(str::to_string),
    };

    let mut statements = vec![(
        "INSERT INTO groups (uuid, organizations_uuid, name, access_all, external_id, creation_date, revision_date)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(uuid) DO UPDATE SET name = ?3, access_all = ?4, external_id = ?5, revision_date = ?6",
        vec![
            db::val(&uuid),
            db::val(org_id),
            db::val(&group.name),
            db::val_i32(group.access_all),
            db::val_opt(&group.external_id),
            db::val(&now),
        ],
    )];
    if data["collections"].is_array() {
        statements.push(("DELETE FROM collections_groups WHERE groups_uuid = ?1", vec![db::val(&uuid)]));
        statements
            .push((SET_COLLECTIONS, vec![db::val(&uuid), db::val(&data["collections"].to_string()), db::val(org_id)]));
    }
    if data["users"].is_array() {
        statements.push(("DELETE FROM groups_users WHERE groups_uuid = ?1", vec![db::val(&uuid)]));
        statements.push((SET_MEMBERS, vec![db::val(&uuid), db::val(&data["users"].to_string()), db::val(org_id)]));
    }
    db::batch(&d1, statements).await?;

    let kind = if group_id.is_some() {
        events::GROUP_UPDATED
    } else {
        events::GROUP_CREATED
    };
    actor.groups(&d1, org_id, kind, std::slice::from_ref(&uuid)).await;
    respond(&group.to_json())
}

/// DELETE …/groups/{id}, or …/groups with {ids}
pub async fn delete(mut req: Request, env: &Env, org_id: &str, group_id: Option<&str>) -> Result<Response> {
    let (actor, d1) = caller(&req, env, org_id, true).await?;
    let wanted = match group_id {
        Some(id) => vec![id.to_string()],
        None => strings(&body(&mut req).await?["ids"]),
    };
    // Only groups of this organization.
    let ids: Vec<String> =
        all(org_id, &d1).await?.into_iter().map(|g| g.uuid).filter(|id| wanted.contains(id)).collect();
    if ids.is_empty() {
        return Err(Error::not_found("Group not found"));
    }
    let json_ids = json!(ids).to_string();
    let statements = [
        "DELETE FROM collections_groups WHERE groups_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM groups_users WHERE groups_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM groups WHERE uuid IN (SELECT value FROM json_each(?1))",
    ]
    .map(|sql| (sql, vec![db::val(&json_ids)]));
    db::batch(&d1, statements.to_vec()).await?;
    actor.groups(&d1, org_id, events::GROUP_DELETED, &ids).await;
    Ok(Response::ok("")?)
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

async fn ids(sql: &str, value: &str, d1: &D1Database) -> Result<Response> {
    let rows: Vec<Id> = db::query_all(d1, sql, &[db::val(value)]).await?;
    respond(&json!(rows.into_iter().map(|r| r.id).collect::<Vec<_>>()))
}

/// GET …/groups/{id}/users
pub async fn members(req: Request, env: &Env, org_id: &str, group_id: &str) -> Result<Response> {
    let (_, d1) = caller(&req, env, org_id, false).await?;
    find(org_id, group_id, &d1).await?;
    ids("SELECT users_organizations_uuid AS id FROM groups_users WHERE groups_uuid = ?1", group_id, &d1).await
}

/// PUT …/groups/{id}/users with [memberIds]
pub async fn set_members(mut req: Request, env: &Env, org_id: &str, group_id: &str) -> Result<Response> {
    let (actor, d1) = caller(&req, env, org_id, true).await?;
    find(org_id, group_id, &d1).await?;
    let users = json!(strings(&body(&mut req).await?)).to_string();
    db::batch(
        &d1,
        vec![
            ("DELETE FROM groups_users WHERE groups_uuid = ?1", vec![db::val(group_id)]),
            (SET_MEMBERS, vec![db::val(group_id), db::val(&users), db::val(org_id)]),
        ],
    )
    .await?;
    actor.groups(&d1, org_id, events::GROUP_UPDATED, &[group_id.to_string()]).await;
    Ok(Response::ok("")?)
}

async fn member_of_org(org_id: &str, member_id: &str, d1: &D1Database) -> Result<()> {
    let found: Option<Id> = db::query_one(
        d1,
        "SELECT uuid AS id FROM users_organizations WHERE uuid = ?1 AND org_uuid = ?2",
        &[db::val(member_id), db::val(org_id)],
    )
    .await?;
    found.map(|_| ()).ok_or_else(|| Error::not_found("Member not found"))
}

/// GET …/users/{member}/groups
pub async fn of_member(req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (_, d1) = caller(&req, env, org_id, false).await?;
    member_of_org(org_id, member_id, &d1).await?;
    ids("SELECT groups_uuid AS id FROM groups_users WHERE users_organizations_uuid = ?1", member_id, &d1).await
}

/// PUT …/users/{member}/groups with {groupIds}
pub async fn set_of_member(mut req: Request, env: &Env, org_id: &str, member_id: &str) -> Result<Response> {
    let (actor, d1) = caller(&req, env, org_id, true).await?;
    member_of_org(org_id, member_id, &d1).await?;
    let groups = json!(strings(&body(&mut req).await?["groupIds"])).to_string();
    db::batch(&d1, assign_to_groups(org_id, member_id, &groups)).await?;
    actor.members(&d1, org_id, events::MEMBER_GROUPS, &[member_id.to_string()]).await;
    Ok(Response::ok("")?)
}

/// Statements that put a member into exactly these groups (a JSON array of ids).
pub fn assign_to_groups(
    org_id: &str,
    member_id: &str,
    group_ids: &str,
) -> Vec<(&'static str, Vec<wasm_bindgen::JsValue>)> {
    vec![
        ("DELETE FROM groups_users WHERE users_organizations_uuid = ?1", vec![db::val(member_id)]),
        (
            "INSERT OR IGNORE INTO groups_users (groups_uuid, users_organizations_uuid)
             SELECT uuid, ?1 FROM groups WHERE organizations_uuid = ?3 AND uuid IN (SELECT value FROM json_each(?2))",
            vec![db::val(member_id), db::val(group_ids), db::val(org_id)],
        ),
    ]
}
