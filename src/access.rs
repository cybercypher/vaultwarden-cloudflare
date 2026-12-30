//! Who may see and change what, following upstream Vaultwarden.
//!
//! Full access to an organization (view `org_full_access`): a confirmed owner or admin, or
//! `access_all` on the member or one of their groups. Everyone else reaches an organization cipher
//! only through a collection assigned to them or to their group (view `effective_collections`).

use serde::Deserialize;
use worker::D1Database;

use crate::db;
use crate::error::Result;

/// Condition on a row `uo` of users_organizations: this member sees everything.
pub const FULL_ACCESS: &str = "EXISTS (SELECT 1 FROM org_full_access f \
     WHERE f.user_uuid = uo.user_uuid AND f.org_uuid = uo.org_uuid)";

#[derive(Clone, Copy)]
pub enum Level {
    Read,
    Write,
    Delete,
}

/// `WHERE` condition on a row of `ciphers` for the user bound at placeholder `user`.
pub fn cipher_filter(user: &str, level: Level) -> String {
    let flags = match level {
        Level::Read => "",
        Level::Write => " AND uc.read_only = 0",
        Level::Delete => " AND (uc.read_only = 0 OR uc.manage = 1)",
    };
    format!(
        "(user_uuid = {user} \
         OR organization_uuid IN (SELECT org_uuid FROM org_full_access WHERE user_uuid = {user}) \
         OR uuid IN (SELECT cc.cipher_uuid FROM effective_collections uc \
             JOIN collections col ON col.uuid = uc.collection_uuid \
             JOIN users_organizations uo ON uo.org_uuid = col.org_uuid AND uo.user_uuid = uc.user_uuid \
             JOIN ciphers_collections cc ON cc.collection_uuid = col.uuid \
             JOIN ciphers x ON x.uuid = cc.cipher_uuid AND x.organization_uuid = col.org_uuid \
             WHERE uc.user_uuid = {user} AND uo.status = 2{flags}))"
    )
}

pub async fn can_access_cipher(cipher_uuid: &str, user_uuid: &str, level: Level, d1: &D1Database) -> Result<bool> {
    let row: Option<serde_json::Value> = db::query_one(
        d1,
        &format!("SELECT uuid FROM ciphers WHERE uuid = ?1 AND {}", cipher_filter("?2", level)),
        &[db::val(cipher_uuid), db::val(user_uuid)],
    )
    .await?;
    Ok(row.is_some())
}

/// A collection as one user sees it.
#[derive(Deserialize)]
pub struct CollectionAccess {
    pub uuid: String,
    pub org_uuid: String,
    pub name: String,
    pub external_id: Option<String>,
    pub read_only: i32,
    pub hide_passwords: i32,
    pub manage: i32,
    pub assigned: i32,
}

impl CollectionAccess {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "name": self.name,
            "externalId": self.external_id,
            "readOnly": self.read_only != 0,
            "hidePasswords": self.hide_passwords != 0,
            "manage": self.manage != 0,
            "object": "collectionDetails",
        })
    }
}

/// All collections of the user's organizations (or of one), with the user's rights.
/// Filter on `assigned` before showing them to an ordinary member.
pub async fn collections(user_uuid: &str, org_uuid: Option<&str>, d1: &D1Database) -> Result<Vec<CollectionAccess>> {
    const FULL: &str = FULL_ACCESS;
    db::query_all(
        d1,
        &format!(
            "SELECT c.uuid, c.org_uuid, c.name, c.external_id,
                CASE WHEN {FULL} THEN 0 ELSE COALESCE(uc.read_only, 0) END AS read_only,
                CASE WHEN {FULL} THEN 0 ELSE COALESCE(uc.hide_passwords, 0) END AS hide_passwords,
                CASE WHEN {FULL} THEN 1 ELSE COALESCE(uc.manage, 0) END AS manage,
                CASE WHEN {FULL} OR uc.user_uuid IS NOT NULL THEN 1 ELSE 0 END AS assigned
             FROM collections c
             JOIN users_organizations uo ON uo.org_uuid = c.org_uuid AND uo.user_uuid = ?1 AND uo.status = 2
             LEFT JOIN effective_collections uc ON uc.collection_uuid = c.uuid AND uc.user_uuid = ?1
             WHERE ?2 IS NULL OR c.org_uuid = ?2"
        ),
        &[db::val(user_uuid), db::val_opt(&org_uuid.map(str::to_string))],
    )
    .await
}
