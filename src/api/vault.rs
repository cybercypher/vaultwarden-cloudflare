//! Cipher views and bulk statements shared by the vault endpoints.
//!
//! The Workers Free plan allows 50 D1 queries per request (a `batch()` counts as one),
//! so nothing here may query once per cipher.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use worker::{D1Database, Env, FormEntry, Request};

use crate::access::{can_access_cipher, cipher_filter, Level};
use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::models::cipher::Cipher;
use crate::util;

const ATTACHMENT_TOKEN_SECS: i64 = 300;

/// Whether the user (?1) can see the cipher in column `column`, optionally narrowed to one cipher (?2).
/// Checked row by row from the small table the column belongs to. Collecting the visible ciphers
/// first would read the whole ciphers table again for every table, and D1 free allows 5M rows a day.
fn visible(column: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM ciphers WHERE uuid = {column} AND (?2 IS NULL OR uuid = ?2) AND {})",
        cipher_filter("?1", Level::Read)
    )
}

/// What a user may do with one cipher; the loosest of its collections wins.
#[derive(Clone, Copy)]
struct Rights {
    read_only: bool,
    hide_passwords: bool,
    manage: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttachmentRow {
    pub id: String,
    pub cipher_uuid: String,
    pub file_name: String,
    pub file_size: i64,
    pub akey: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct AttachmentClaims {
    pub exp: i64,
    pub iss: String,
    pub sub: String,  // cipher UUID
    pub file: String, // attachment ID
}

pub fn domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_else(|_| "https://vaultwarden.example.com".to_string())
}

pub fn d1(env: &Env) -> Result<D1Database> {
    env.d1("DB").map_err(|e| Error::internal(e.to_string()))
}

pub fn attachment_json(att: &AttachmentRow, env: &Env) -> Result<Value> {
    let domain = domain(env);
    let claims = AttachmentClaims {
        exp: chrono::Utc::now().timestamp() + ATTACHMENT_TOKEN_SECS,
        iss: format!("{domain}|attachment"),
        sub: att.cipher_uuid.clone(),
        file: att.id.clone(),
    };
    let token = auth::encode_jwt(&claims, env)?;
    Ok(json!({
        "id": att.id,
        "url": format!("{domain}/attachments/{}/{}?token={token}", att.cipher_uuid, att.id),
        "fileName": att.file_name,
        "size": att.file_size.to_string(),
        "sizeName": format_size(att.file_size),
        "key": att.akey,
        "object": "attachment",
    }))
}

fn format_size(bytes: i64) -> String {
    if bytes < 1024 {
        format!("{bytes} Bytes")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Everything about a user's ciphers that lives outside the cipher row.
#[derive(Default)]
pub struct Views {
    folders: HashMap<String, String>,
    favorites: HashSet<String>,
    collections: HashMap<String, Vec<String>>,
    rights: HashMap<String, Rights>,
    attachments: HashMap<String, Vec<AttachmentRow>>,
    archives: HashMap<String, String>,
}

impl Views {
    pub async fn load(user_uuid: &str, only: Option<&str>, d1: &D1Database) -> Result<Views> {
        #[derive(Deserialize)]
        struct Pair {
            cipher_uuid: String,
            value: String,
        }
        let params = [db::val(user_uuid), db::val_opt(&only.map(str::to_string))];
        let mut views = Views::default();

        let folders: Vec<Pair> = db::query_all(
            d1,
            &format!(
                "SELECT fc.cipher_uuid, fc.folder_uuid AS value FROM folders_ciphers fc \
                 JOIN folders f ON f.uuid = fc.folder_uuid WHERE f.user_uuid = ?1 AND {}",
                visible("fc.cipher_uuid")
            ),
            &params,
        )
        .await?;
        views.folders = folders.into_iter().map(|p| (p.cipher_uuid, p.value)).collect();

        let favorites: Vec<Pair> = db::query_all(
            d1,
            &format!(
                "SELECT cipher_uuid, user_uuid AS value FROM favorites WHERE user_uuid = ?1 AND {}",
                visible("cipher_uuid")
            ),
            &params,
        )
        .await?;
        views.favorites = favorites.into_iter().map(|p| p.cipher_uuid).collect();

        #[derive(Deserialize)]
        struct Link {
            cipher_uuid: String,
            collection_uuid: String,
            read_only: i32,
            hide_passwords: i32,
            manage: i32,
        }
        const FULL: &str = crate::access::FULL_ACCESS;
        let links: Vec<Link> = db::query_all(
            d1,
            &format!(
                "SELECT cc.cipher_uuid, cc.collection_uuid,
                    CASE WHEN {FULL} THEN 0 ELSE uc.read_only END AS read_only,
                    CASE WHEN {FULL} THEN 0 ELSE uc.hide_passwords END AS hide_passwords,
                    CASE WHEN {FULL} THEN 1 ELSE uc.manage END AS manage
                 FROM ciphers_collections cc
                 JOIN collections col ON col.uuid = cc.collection_uuid
                 JOIN ciphers x ON x.uuid = cc.cipher_uuid AND x.organization_uuid = col.org_uuid
                 JOIN users_organizations uo ON uo.org_uuid = col.org_uuid AND uo.user_uuid = ?1 AND uo.status = 2
                 LEFT JOIN effective_collections uc ON uc.collection_uuid = col.uuid AND uc.user_uuid = ?1
                 WHERE ({FULL} OR uc.user_uuid IS NOT NULL) AND (?2 IS NULL OR cc.cipher_uuid = ?2)"
            ),
            &params,
        )
        .await?;
        for link in links {
            let rights = views.rights.entry(link.cipher_uuid.clone()).or_insert(Rights {
                read_only: true,
                hide_passwords: true,
                manage: false,
            });
            rights.read_only &= link.read_only != 0;
            rights.hide_passwords &= link.hide_passwords != 0;
            rights.manage |= link.manage != 0;
            views.collections.entry(link.cipher_uuid).or_default().push(link.collection_uuid);
        }

        let attachments: Vec<AttachmentRow> =
            db::query_all(d1, &format!("SELECT * FROM attachments WHERE {}", visible("cipher_uuid")), &params).await?;
        for att in attachments {
            views.attachments.entry(att.cipher_uuid.clone()).or_default().push(att);
        }

        let archives: Vec<Pair> = db::query_all(
            d1,
            &format!(
                "SELECT cipher_uuid, archived_at AS value FROM archives WHERE user_uuid = ?1 AND {}",
                visible("cipher_uuid")
            ),
            &params,
        )
        .await?;
        views.archives = archives.into_iter().map(|p| (p.cipher_uuid, p.value)).collect();

        Ok(views)
    }

    pub fn json(&self, cipher: &Cipher, env: &Env) -> Result<Value> {
        let attachments = self
            .attachments
            .get(&cipher.uuid)
            .map(|list| list.iter().map(|a| attachment_json(a, env)).collect::<Result<Vec<_>>>())
            .transpose()?
            .unwrap_or_default();
        let mut json = cipher.to_json(
            self.folders.get(&cipher.uuid).map(String::as_str),
            self.favorites.contains(&cipher.uuid),
            &attachments,
        );
        json["collectionIds"] = json!(self.collections.get(&cipher.uuid).cloned().unwrap_or_default());
        // No row means a personal item or full access to the organization.
        if let Some(rights) = self.rights.get(&cipher.uuid) {
            let delete = !rights.read_only || rights.manage;
            json["edit"] = json!(!rights.read_only);
            json["viewPassword"] = json!(!rights.hide_passwords);
            json["permissions"] = json!({"delete": delete, "restore": delete});
        }
        json["archivedDate"] = json!(self.archives.get(&cipher.uuid).map(|d| util::format_date(d)));
        Ok(json)
    }
}

/// One cipher as the client sees it, read fresh from the database.
pub async fn cipher_json(uuid: &str, user_uuid: &str, env: &Env, d1: &D1Database) -> Result<Value> {
    let cipher = Cipher::find_by_uuid(uuid, d1).await?.ok_or_else(|| Error::not_found("Cipher not found"))?;
    Views::load(user_uuid, Some(uuid), d1).await?.json(&cipher, env)
}

/// The cipher, if the user has at least this level of access to it.
pub async fn accessible_cipher(uuid: &str, user_uuid: &str, level: Level, d1: &D1Database) -> Result<Cipher> {
    let cipher = Cipher::find_by_uuid(uuid, d1).await?.ok_or_else(|| Error::not_found("Cipher not found"))?;
    if !can_access_cipher(uuid, user_uuid, level, d1).await? {
        if can_access_cipher(uuid, user_uuid, Level::Read, d1).await? {
            return Err(Error::bad_request("You do not have permission to change this item"));
        }
        return Err(Error::not_found("Cipher not found"));
    }
    Ok(cipher)
}

/// Uploaded file bytes. Clients send multipart with a `data` part, not the bare file.
pub async fn read_upload(req: &mut Request) -> Result<Vec<u8>> {
    let content_type = req.headers().get("Content-Type").ok().flatten().unwrap_or_default();
    if !content_type.starts_with("multipart/") {
        return req.bytes().await.map_err(|e| Error::bad_request(e.to_string()));
    }
    let form = req.form_data().await.map_err(|e| Error::bad_request(e.to_string()))?;
    match form.get("data") {
        Some(FormEntry::File(file)) => file.bytes().await.map_err(|e| Error::bad_request(e.to_string())),
        _ => Err(Error::bad_request("Multipart upload has no file part named data")),
    }
}
