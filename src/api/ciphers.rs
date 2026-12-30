use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::access::{cipher_filter, Level};
use crate::api::events::{self, Actor};
use crate::api::vault::{accessible_cipher, cipher_json, d1, domain, AttachmentRow, Views};
use crate::auth::{self, LoginJwtClaims};
use crate::db;
use crate::error::{Error, Result};
use crate::models::cipher::{Cipher, Favorite};
use crate::models::folder::{Folder, FolderCipher};
use crate::notifications::{notify_cipher_update, UpdateType};
use crate::util;

/// Bulk condition: ids in ?1 (JSON array) that user ?2 has this access to.
fn selected(level: Level) -> String {
    format!("uuid IN (SELECT value FROM json_each(?1)) AND {}", cipher_filter("?2", level))
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

fn session(req: &Request, env: &Env) -> Result<(LoginJwtClaims, D1Database)> {
    Ok((auth::get_auth_user(req, &domain(env), env)?, d1(env)?))
}

async fn body(req: &mut Request) -> Result<Value> {
    req.json().await.map_err(|e| Error::bad_request(e.to_string()))
}

fn respond(value: &Value) -> Result<Response> {
    Response::from_json(value).map_err(|e| Error::internal(e.to_string()))
}

fn empty() -> Result<Response> {
    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

fn list_of(data: Vec<Value>) -> Result<Response> {
    respond(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))
}

/// The `ids` array of a bulk request, as a JSON string for `json_each`.
fn selected_ids(data: &Value) -> Result<String> {
    let ids = data["ids"].as_array().ok_or_else(|| Error::bad_request("ids array required"))?;
    Ok(Value::Array(ids.clone()).to_string())
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect()
}

async fn changed(env: &Env, claims: &LoginJwtClaims, cipher: &Cipher, kind: UpdateType) {
    notify_cipher_update(
        env,
        kind,
        &cipher.uuid,
        &claims.sub,
        cipher.organization_uuid.as_deref(),
        Some(&claims.device),
    )
    .await;
}

/// Copy the request fields onto a cipher. Ownership is not touched.
pub fn apply_cipher_data(cipher: &mut Cipher, data: &Value) -> Result<()> {
    cipher.atype = data["type"].as_i64().ok_or_else(|| Error::bad_request("type is required"))? as i32;
    cipher.name = data["name"].as_str().ok_or_else(|| Error::bad_request("name is required"))?.to_string();
    let optional_json = |key: &str| data.get(key).filter(|v| !v.is_null()).map(Value::to_string);
    cipher.notes = data["notes"].as_str().map(str::to_string);
    cipher.fields = optional_json("fields");
    cipher.password_history = optional_json("passwordHistory");
    cipher.reprompt = data["reprompt"].as_i64().map(|r| r as i32);
    cipher.akey = data["key"].as_str().map(str::to_string);

    let type_data = match cipher.atype {
        1 => data.get("login"),
        2 => data.get("secureNote"),
        3 => data.get("card"),
        4 => data.get("identity"),
        5 => data.get("sshKey"),
        _ => None,
    };
    cipher.data = type_data.map(Value::to_string).unwrap_or_else(|| "{}".to_string());
    Ok(())
}

/// Collections of an organization that the user may put items into.
async fn writable_collections(user_uuid: &str, org_uuid: &str, d1: &D1Database) -> Result<HashSet<String>> {
    let rows: Vec<Id> = db::query_all(
        d1,
        "SELECT c.uuid AS id FROM collections c
         JOIN users_organizations uo ON uo.org_uuid = c.org_uuid
         WHERE c.org_uuid = ?2 AND uo.user_uuid = ?1 AND uo.status = 2
           AND (EXISTS (SELECT 1 FROM org_full_access f WHERE f.user_uuid = ?1 AND f.org_uuid = ?2)
                OR EXISTS (SELECT 1 FROM effective_collections uc
                WHERE uc.user_uuid = ?1 AND uc.collection_uuid = c.uuid AND uc.read_only = 0))",
        &[db::val(user_uuid), db::val(org_uuid)],
    )
    .await?;
    Ok(rows.into_iter().map(|r| r.id).collect())
}

async fn require_member(user_uuid: &str, org_uuid: &str, d1: &D1Database) -> Result<()> {
    let member: Option<Value> = db::query_one(
        d1,
        "SELECT uuid FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = 2",
        &[db::val(user_uuid), db::val(org_uuid)],
    )
    .await?;
    member.map(|_| ()).ok_or_else(|| Error::bad_request("Not a confirmed member of this organization"))
}

async fn has_full_access(user_uuid: &str, org_uuid: &str, d1: &D1Database) -> Result<bool> {
    let member: Option<Value> = db::query_one(
        d1,
        "SELECT org_uuid FROM org_full_access WHERE user_uuid = ?1 AND org_uuid = ?2",
        &[db::val(user_uuid), db::val(org_uuid)],
    )
    .await?;
    Ok(member.is_some())
}

async fn check_folder(folder_id: Option<&str>, user_uuid: &str, d1: &D1Database) -> Result<()> {
    if let Some(fid) = folder_id {
        let folder = Folder::find_by_uuid(fid, d1).await?;
        if folder.as_ref().map(|f| f.user_uuid.as_str()) != Some(user_uuid) {
            return Err(Error::bad_request("Folder does not belong to user"));
        }
    }
    Ok(())
}

/// Set the user's own folder for a cipher, leaving other members' folders alone.
async fn set_folder(cipher_uuid: &str, user_uuid: &str, folder_id: Option<&str>, d1: &D1Database) -> Result<()> {
    db::execute(
        d1,
        "DELETE FROM folders_ciphers WHERE cipher_uuid = ?1
         AND folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?2)",
        &[db::val(cipher_uuid), db::val(user_uuid)],
    )
    .await?;
    if let Some(fid) = folder_id {
        FolderCipher::save(cipher_uuid, fid, d1).await?;
    }
    Ok(())
}

/// GET /api/ciphers
pub async fn list(req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let ciphers = Cipher::find_by_user_visible(&claims.sub, &d1).await?;
    let views = Views::load(&claims.sub, None, &d1).await?;
    list_of(ciphers.iter().map(|c| views.json(c, env)).collect::<Result<_>>()?)
}

async fn forbid_personal(user_uuid: &str, d1: &D1Database) -> Result<()> {
    let message = "An organization policy requires new items to belong to the organization";
    crate::api::policies::forbid(user_uuid, crate::api::policies::PERSONAL_OWNERSHIP, message, d1).await
}

/// GET /api/ciphers/:uuid
pub async fn get(req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    accessible_cipher(uuid, &claims.sub, Level::Read, &d1).await?;
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// POST /api/ciphers, /api/ciphers/create and /api/ciphers/admin
pub async fn create(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let request = body(&mut req).await?;
    // Organization items arrive as {cipher, collectionIds}.
    let data = if request["cipher"].is_object() {
        &request["cipher"]
    } else {
        &request
    };

    let mut cipher = Cipher::new(0, String::new());
    apply_cipher_data(&mut cipher, data)?;
    let mut collections = Vec::new();
    match data["organizationId"].as_str().filter(|o| !o.is_empty()) {
        Some(org) => {
            require_member(&claims.sub, org, &d1).await?;
            collections = strings(&request["collectionIds"]);
            let writable = writable_collections(&claims.sub, org, &d1).await?;
            if collections.is_empty() && !has_full_access(&claims.sub, org, &d1).await? {
                return Err(Error::bad_request("Select a collection you can write to"));
            }
            if collections.iter().any(|c| !writable.contains(c)) {
                return Err(Error::bad_request("No write access to the collection"));
            }
            cipher.organization_uuid = Some(org.to_string());
        }
        None => {
            forbid_personal(&claims.sub, &d1).await?;
            cipher.user_uuid = Some(claims.sub.clone());
        }
    }
    let folder_id = data["folderId"].as_str().filter(|f| !f.is_empty());
    check_folder(folder_id, &claims.sub, &d1).await?;

    cipher.save(&d1).await?;
    if !collections.is_empty() {
        db::execute(
            &d1,
            "INSERT OR IGNORE INTO ciphers_collections (cipher_uuid, collection_uuid)
             SELECT ?1, value FROM json_each(?2)",
            &[db::val(&cipher.uuid), db::val(&json!(collections).to_string())],
        )
        .await?;
    }
    if let Some(fid) = folder_id {
        FolderCipher::save(&cipher.uuid, fid, &d1).await?;
    }
    if let Some(favorite) = data["favorite"].as_bool() {
        Favorite::set(&claims.sub, &cipher.uuid, favorite, &d1).await?;
    }

    actor.ciphers(&d1, events::CIPHER_CREATED, &json!([cipher.uuid]).to_string()).await;
    changed(env, &claims, &cipher, UpdateType::SyncCipherCreate).await;
    respond(&cipher_json(&cipher.uuid, &claims.sub, env, &d1).await?)
}

/// PUT /api/ciphers/:uuid
pub async fn update(mut req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let mut cipher = accessible_cipher(uuid, &claims.sub, Level::Write, &d1).await?;
    let data = body(&mut req).await?;

    let organization = data["organizationId"].as_str().filter(|o| !o.is_empty());
    if organization.is_some() && organization != cipher.organization_uuid.as_deref() {
        return Err(Error::bad_request("Organization mismatch. Sync and try again."));
    }
    let folder_id = data["folderId"].as_str().filter(|f| !f.is_empty());
    check_folder(folder_id, &claims.sub, &d1).await?;

    apply_cipher_data(&mut cipher, &data)?;
    cipher.updated_at = util::now_utc();
    cipher.save(&d1).await?;
    set_folder(uuid, &claims.sub, folder_id, &d1).await?;
    if let Some(favorite) = data["favorite"].as_bool() {
        Favorite::set(&claims.sub, uuid, favorite, &d1).await?;
    }

    actor.ciphers(&d1, events::CIPHER_UPDATED, &json!([uuid]).to_string()).await;
    changed(env, &claims, &cipher, UpdateType::SyncCipherUpdate).await;
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// PUT /api/ciphers/:uuid/partial (folder and favorite only)
pub async fn update_partial(mut req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    accessible_cipher(uuid, &claims.sub, Level::Read, &d1).await?;
    let data = body(&mut req).await?;
    let folder_id = data["folderId"].as_str().filter(|f| !f.is_empty());
    check_folder(folder_id, &claims.sub, &d1).await?;
    set_folder(uuid, &claims.sub, folder_id, &d1).await?;
    if let Some(favorite) = data["favorite"].as_bool() {
        Favorite::set(&claims.sub, uuid, favorite, &d1).await?;
    }
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// Delete the selected ciphers, their links and their stored files.
async fn delete_ciphers(ids: &str, user_uuid: &str, env: &Env, d1: &D1Database, actor: &Actor) -> Result<()> {
    let params = [db::val(ids), db::val(user_uuid)];
    let found: Vec<Id> =
        db::query_all(d1, &format!("SELECT uuid AS id FROM ciphers WHERE {}", selected(Level::Delete)), &params)
            .await?;
    let found = json!(found.into_iter().map(|f| f.id).collect::<Vec<_>>()).to_string();

    actor.ciphers(d1, events::CIPHER_DELETED, &found).await;

    let files: Vec<AttachmentRow> = db::query_all(
        d1,
        "SELECT * FROM attachments WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        &[db::val(&found)],
    )
    .await?;
    for file in files {
        let _ = crate::storage::delete(env, &format!("attachments/{}/{}", file.cipher_uuid, file.id)).await;
    }

    let statements = [
        "DELETE FROM folders_ciphers WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM ciphers_collections WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM favorites WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM archives WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM attachments WHERE cipher_uuid IN (SELECT value FROM json_each(?1))",
        "DELETE FROM ciphers WHERE uuid IN (SELECT value FROM json_each(?1))",
    ];
    db::batch(d1, statements.into_iter().map(|s| (s, vec![db::val(&found)])).collect()).await
}

/// DELETE /api/ciphers/:uuid
pub async fn delete(req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let cipher = accessible_cipher(uuid, &claims.sub, Level::Delete, &d1).await?;
    changed(env, &claims, &cipher, UpdateType::SyncLoginDelete).await;
    delete_ciphers(&json!([uuid]).to_string(), &claims.sub, env, &d1, &actor).await?;
    empty()
}

/// DELETE /api/ciphers (bulk permanent delete)
pub async fn delete_selected(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let ids = selected_ids(&body(&mut req).await?)?;
    delete_ciphers(&ids, &claims.sub, env, &d1, &actor).await?;
    empty()
}

/// PUT /api/ciphers/:uuid/delete (move to trash)
pub async fn soft_delete(req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    accessible_cipher(uuid, &claims.sub, Level::Delete, &d1).await?;
    Cipher::soft_delete(uuid, &d1).await?;
    actor.ciphers(&d1, events::CIPHER_SOFT_DELETED, &json!([uuid]).to_string()).await;
    empty()
}

/// PUT /api/ciphers/delete (bulk move to trash)
pub async fn soft_delete_selected(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let ids = selected_ids(&body(&mut req).await?)?;
    db::execute(
        &d1,
        &format!("UPDATE ciphers SET deleted_at = ?3, updated_at = ?3 WHERE {}", selected(Level::Delete)),
        &[db::val(&ids), db::val(&claims.sub), db::val(&util::now_utc())],
    )
    .await?;
    actor.ciphers(&d1, events::CIPHER_SOFT_DELETED, &ids).await;
    empty()
}

/// PUT /api/ciphers/:uuid/restore
pub async fn restore(req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    accessible_cipher(uuid, &claims.sub, Level::Delete, &d1).await?;
    Cipher::restore(uuid, &d1).await?;
    actor.ciphers(&d1, events::CIPHER_RESTORED, &json!([uuid]).to_string()).await;
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// The selected ciphers as the client sees them.
async fn selected_views(ids: &str, user_uuid: &str, env: &Env, d1: &D1Database) -> Result<Response> {
    let ciphers: Vec<Cipher> = db::query_all(
        d1,
        &format!("SELECT * FROM ciphers WHERE {}", selected(Level::Read)),
        &[db::val(ids), db::val(user_uuid)],
    )
    .await?;
    let views = Views::load(user_uuid, None, d1).await?;
    list_of(ciphers.iter().map(|c| views.json(c, env)).collect::<Result<_>>()?)
}

/// PUT /api/ciphers/restore (bulk restore from trash)
pub async fn restore_selected(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let ids = selected_ids(&body(&mut req).await?)?;
    db::execute(
        &d1,
        &format!("UPDATE ciphers SET deleted_at = NULL, updated_at = ?3 WHERE {}", selected(Level::Delete)),
        &[db::val(&ids), db::val(&claims.sub), db::val(&util::now_utc())],
    )
    .await?;
    actor.ciphers(&d1, events::CIPHER_RESTORED, &ids).await;
    selected_views(&ids, &claims.sub, env, &d1).await
}

async fn set_archived(ids: &str, user_uuid: &str, archived: bool, d1: &D1Database) -> Result<()> {
    let now = util::now_utc();
    let selected = selected(Level::Read);
    let params = || vec![db::val(ids), db::val(user_uuid), db::val(&now)];
    let write = if archived {
        format!(
            "INSERT OR REPLACE INTO archives (user_uuid, cipher_uuid, archived_at) \
             SELECT ?2, uuid, ?3 FROM ciphers WHERE {selected}"
        )
    } else {
        "DELETE FROM archives WHERE user_uuid = ?2 AND cipher_uuid IN (SELECT value FROM json_each(?1)) AND ?3 IS NOT NULL"
            .to_string()
    };
    let touch = format!("UPDATE ciphers SET updated_at = ?3 WHERE {selected}");
    db::batch(d1, vec![(write.as_str(), params()), (touch.as_str(), params())]).await
}

/// PUT /api/ciphers/:uuid/archive and /unarchive
pub async fn archive(req: Request, env: &Env, uuid: &str, archived: bool) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    accessible_cipher(uuid, &claims.sub, Level::Read, &d1).await?;
    set_archived(&json!([uuid]).to_string(), &claims.sub, archived, &d1).await?;
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// PUT /api/ciphers/archive and /unarchive
pub async fn archive_selected(mut req: Request, env: &Env, archived: bool) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let ids = selected_ids(&body(&mut req).await?)?;
    set_archived(&ids, &claims.sub, archived, &d1).await?;
    selected_views(&ids, &claims.sub, env, &d1).await
}

/// Move personal ciphers into an organization. The client re-encrypts them with the
/// organization key and sends the new data.
async fn share_ciphers(
    claims: &LoginJwtClaims,
    items: &[(String, &Value)],
    collection_ids: &[String],
    d1: &D1Database,
) -> Result<()> {
    let org = items
        .first()
        .and_then(|(_, data)| data["organizationId"].as_str())
        .ok_or_else(|| Error::bad_request("organizationId is required"))?;
    require_member(&claims.sub, org, d1).await?;
    let writable = writable_collections(&claims.sub, org, d1).await?;
    if collection_ids.is_empty() || collection_ids.iter().any(|c| !writable.contains(c)) {
        return Err(Error::bad_request("Select a collection you can write to"));
    }

    let owner = [db::val(&claims.sub)];
    let owned: Vec<Cipher> = db::query_all(d1, "SELECT * FROM ciphers WHERE user_uuid = ?1", &owner).await?;
    let mut owned: HashMap<String, Cipher> = owned.into_iter().map(|c| (c.uuid.clone(), c)).collect();
    let attachments: Vec<AttachmentRow> = db::query_all(
        d1,
        "SELECT * FROM attachments WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ?1)",
        &owner,
    )
    .await?;

    let collections = json!(collection_ids).to_string();
    let now = util::now_utc();
    let mut statements = Vec::new();
    for (uuid, data) in items {
        if data["organizationId"].as_str() != Some(org) {
            return Err(Error::bad_request("All items must go to the same organization"));
        }
        let mut cipher = owned.remove(uuid).ok_or_else(|| Error::not_found("Cipher not found"))?;
        apply_cipher_data(&mut cipher, data)?;
        cipher.user_uuid = None;
        cipher.organization_uuid = Some(org.to_string());
        cipher.updated_at = now.clone();

        for att in attachments.iter().filter(|a| &a.cipher_uuid == uuid) {
            let new = &data["attachments2"][att.id.as_str()];
            let (Some(name), Some(key)) = (new["fileName"].as_str(), new["key"].as_str()) else {
                return Err(Error::bad_request("An attachment was not re-encrypted. Sync and try again."));
            };
            statements.push((
                "UPDATE attachments SET file_name = ?1, akey = ?2 WHERE id = ?3",
                vec![db::val(name), db::val(key), db::val(&att.id)],
            ));
        }
        statements.push(cipher.save_statement());
        statements.push((
            "INSERT OR IGNORE INTO ciphers_collections (cipher_uuid, collection_uuid) SELECT ?1, value FROM json_each(?2)",
            vec![db::val(uuid), db::val(&collections)],
        ));
    }
    db::batch(d1, statements).await
}

/// PUT/POST /api/ciphers/:uuid/share
pub async fn share(mut req: Request, env: &Env, uuid: &str) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let data = body(&mut req).await?;
    let items = [(uuid.to_string(), &data["cipher"])];
    share_ciphers(&claims, &items, &strings(&data["collectionIds"]), &d1).await?;
    actor.ciphers(&d1, events::CIPHER_SHARED, &json!([uuid]).to_string()).await;
    respond(&cipher_json(uuid, &claims.sub, env, &d1).await?)
}

/// PUT /api/ciphers/share (bulk)
pub async fn share_selected(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let data = body(&mut req).await?;
    let items = data["ciphers"]
        .as_array()
        .ok_or_else(|| Error::bad_request("ciphers array required"))?
        .iter()
        .map(|c| {
            let id = c["id"].as_str().ok_or_else(|| Error::bad_request("id is required"))?;
            Ok((id.to_string(), c))
        })
        .collect::<Result<Vec<_>>>()?;
    share_ciphers(&claims, &items, &strings(&data["collectionIds"]), &d1).await?;
    let ids = json!(items.iter().map(|(id, _)| id).collect::<Vec<_>>()).to_string();
    actor.ciphers(&d1, events::CIPHER_SHARED, &ids).await;
    selected_views(&ids, &claims.sub, env, &d1).await
}

/// PUT/POST /api/ciphers/:uuid/collections (and the `_v2` and `-admin` variants)
pub async fn set_collections(mut req: Request, env: &Env, uuid: &str, v2: bool) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let actor = Actor::new(&req, env, &claims.sub);
    let cipher = accessible_cipher(uuid, &claims.sub, Level::Write, &d1).await?;
    let org = cipher.organization_uuid.as_deref().ok_or_else(|| Error::bad_request("Not an organization item"))?;
    let data = body(&mut req).await?;
    let wanted = strings(&data["collectionIds"]);
    let writable = writable_collections(&claims.sub, org, &d1).await?;
    if wanted.iter().any(|c| !writable.contains(c)) {
        return Err(Error::bad_request("No write access to the collection"));
    }

    // Collections the user cannot write to stay as they are.
    let writable_json = json!(writable.into_iter().collect::<Vec<_>>()).to_string();
    let wanted_json = json!(wanted).to_string();
    let now = util::now_utc();
    db::batch(
        &d1,
        vec![
            (
                "DELETE FROM ciphers_collections WHERE cipher_uuid = ?1
                 AND collection_uuid IN (SELECT value FROM json_each(?2))",
                vec![db::val(uuid), db::val(&writable_json)],
            ),
            (
                "INSERT OR IGNORE INTO ciphers_collections (cipher_uuid, collection_uuid)
                 SELECT ?1, value FROM json_each(?2)",
                vec![db::val(uuid), db::val(&wanted_json)],
            ),
            ("UPDATE ciphers SET updated_at = ?1 WHERE uuid = ?2", vec![db::val(&now), db::val(uuid)]),
        ],
    )
    .await?;

    actor.ciphers(&d1, events::CIPHER_COLLECTIONS, &json!([uuid]).to_string()).await;

    let view = cipher_json(uuid, &claims.sub, env, &d1).await?;
    if v2 {
        respond(&json!({"unavailable": false, "cipher": view, "object": "optionalCipherDetails"}))
    } else {
        respond(&view)
    }
}

/// PUT /api/ciphers/move (move ciphers to a folder)
pub async fn move_selected(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let data = body(&mut req).await?;
    let ids = selected_ids(&data)?;
    let folder_id = data["folderId"].as_str().filter(|f| !f.is_empty());
    check_folder(folder_id, &claims.sub, &d1).await?;

    let remove = "DELETE FROM folders_ciphers WHERE cipher_uuid IN (SELECT value FROM json_each(?1))
         AND folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?2)";
    let insert = format!(
        "INSERT OR REPLACE INTO folders_ciphers (cipher_uuid, folder_uuid) SELECT uuid, ?3 FROM ciphers WHERE {}",
        selected(Level::Read)
    );
    let mut statements = vec![(remove, vec![db::val(&ids), db::val(&claims.sub)])];
    if let Some(fid) = folder_id {
        statements.push((insert.as_str(), vec![db::val(&ids), db::val(&claims.sub), db::val(fid)]));
    }
    db::batch(&d1, statements).await?;
    empty()
}

/// POST /api/ciphers/import
pub async fn import(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    forbid_personal(&claims.sub, &d1).await?;
    let data = body(&mut req).await?;
    let now = util::now_utc();
    let mut statements = Vec::new();

    let mut folders = Vec::new();
    for folder in data["folders"].as_array().into_iter().flatten() {
        let name = folder["name"].as_str().ok_or_else(|| Error::bad_request("folder name is required"))?;
        folders.push(Folder::new(claims.sub.clone(), name.to_string()));
    }
    for folder in &folders {
        statements.push((
            "INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES (?1, ?2, ?2, ?3, ?4)",
            vec![db::val(&folder.uuid), db::val(&now), db::val(&claims.sub), db::val(&folder.name)],
        ));
    }

    let mut folder_of: HashMap<u64, u64> = HashMap::new();
    for rel in data["folderRelationships"].as_array().into_iter().flatten() {
        if let (Some(cipher), Some(folder)) = (rel["key"].as_u64(), rel["value"].as_u64()) {
            folder_of.insert(cipher, folder);
        }
    }
    for (index, item) in data["ciphers"].as_array().into_iter().flatten().enumerate() {
        let mut cipher = Cipher::new(0, String::new());
        apply_cipher_data(&mut cipher, item)?;
        cipher.user_uuid = Some(claims.sub.clone());
        statements.push(cipher.save_statement());
        if item["favorite"].as_bool() == Some(true) {
            statements.push((
                "INSERT OR REPLACE INTO favorites (user_uuid, cipher_uuid) VALUES (?1, ?2)",
                vec![db::val(&claims.sub), db::val(&cipher.uuid)],
            ));
        }
        if let Some(folder) = folder_of.get(&(index as u64)).and_then(|f| folders.get(*f as usize)) {
            statements.push((
                "INSERT OR REPLACE INTO folders_ciphers (cipher_uuid, folder_uuid) VALUES (?1, ?2)",
                vec![db::val(&cipher.uuid), db::val(&folder.uuid)],
            ));
        }
    }

    db::batch(&d1, statements).await?;
    empty()
}

/// POST /api/ciphers/purge: the personal vault, or one organization with ?organizationId=
pub async fn purge(mut req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let data = body(&mut req).await?;
    let password =
        data["masterPasswordHash"].as_str().ok_or_else(|| Error::bad_request("masterPasswordHash required"))?;
    let user =
        crate::models::User::find_by_uuid(&claims.sub, &d1).await?.ok_or_else(|| Error::not_found("User not found"))?;
    if !user.check_valid_password(password) {
        return Err(Error::bad_request("Invalid password"));
    }

    let url = req.url().map_err(|e| Error::internal(e.to_string()))?;
    let organization = url.query_pairs().find(|(k, _)| k == "organizationId").map(|(_, v)| v.into_owned());
    let ids: Vec<Id> = match &organization {
        Some(org) => {
            let owner: Option<Value> = db::query_one(
                &d1,
                "SELECT uuid FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = 2 AND atype = 0",
                &[db::val(&claims.sub), db::val(org)],
            )
            .await?;
            if owner.is_none() {
                return Err(Error::unauthorized("Only owners can purge an organization vault"));
            }
            db::query_all(&d1, "SELECT uuid AS id FROM ciphers WHERE organization_uuid = ?1", &[db::val(org)]).await?
        }
        None => {
            db::query_all(&d1, "SELECT uuid AS id FROM ciphers WHERE user_uuid = ?1", &[db::val(&claims.sub)]).await?
        }
    };
    let ids = json!(ids.into_iter().map(|i| i.id).collect::<Vec<_>>()).to_string();
    delete_ciphers(&ids, &claims.sub, env, &d1, &Actor::new(&req, env, &claims.sub)).await?;
    empty()
}

/// GET /api/ciphers/organization-details?organizationId= (admin console)
pub async fn organization_details(req: Request, env: &Env) -> Result<Response> {
    let (claims, d1) = session(&req, env)?;
    let url = req.url().map_err(|e| Error::internal(e.to_string()))?;
    let org = url
        .query_pairs()
        .find(|(k, _)| k == "organizationId")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| Error::bad_request("organizationId is required"))?;
    require_member(&claims.sub, &org, &d1).await?;
    let ciphers: Vec<Cipher> = db::query_all(
        &d1,
        &format!("SELECT * FROM ciphers WHERE organization_uuid = ?2 AND {}", cipher_filter("?1", Level::Read)),
        &[db::val(&claims.sub), db::val(&org)],
    )
    .await?;
    let views = Views::load(&claims.sub, None, &d1).await?;
    list_of(ciphers.iter().map(|c| views.json(c, env)).collect::<Result<_>>()?)
}
