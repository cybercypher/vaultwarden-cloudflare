use serde_json::{json, Value};
use worker::{Env, Request, Response};

use crate::access::Level;
use crate::api::vault::{accessible_cipher, attachment_json, AttachmentClaims, AttachmentRow};
use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::util;

/// POST /api/ciphers/:cipher_id/attachment/v2
pub async fn create_v2(mut req: Request, env: &Env, cipher_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    accessible_cipher(cipher_id, &claims.sub, Level::Write, &d1).await?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let file_name = body["fileName"].as_str().unwrap_or("attachment");
    let file_size = body["fileSize"].as_i64().unwrap_or(0);
    let key = body["key"].as_str();

    let att_id = crypto::generate_id::<10>();

    // Create attachment record
    db::execute(
        &d1,
        "INSERT INTO attachments (id, cipher_uuid, file_name, file_size, akey) VALUES (?1, ?2, ?3, ?4, ?5)",
        &[
            db::val(&att_id),
            db::val(cipher_id),
            db::val(file_name),
            db::val_i64(file_size),
            db::val_opt(&key.map(|s| s.to_string())),
        ],
    )
    .await?;

    // Update cipher revision
    db::execute(
        &d1,
        "UPDATE ciphers SET updated_at = ?1 WHERE uuid = ?2",
        &[db::val(&util::now_utc()), db::val(cipher_id)],
    )
    .await?;

    let view = crate::api::vault::cipher_json(cipher_id, &claims.sub, env, &d1).await?;
    let response = json!({
        "attachmentId": att_id,
        "cipherResponse": view,
        "cipherMiniResponse": view,
        "fileUploadType": 0,
        "url": format!("{}/api/ciphers/{}/attachment/{}", domain, cipher_id, att_id),
        "object": "attachment-fileUpload",
    });

    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/ciphers/:cipher_id/attachment/:att_id (upload file data)
pub async fn upload(mut req: Request, env: &Env, cipher_id: &str, att_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    accessible_cipher(cipher_id, &claims.sub, Level::Write, &d1).await?;

    find(&d1, cipher_id, att_id).await?;

    let file_data = crate::api::vault::read_upload(&mut req).await?;
    let file_size = file_data.len() as i64;
    let storage_key = format!("attachments/{}/{}", cipher_id, att_id);

    crate::storage::put(env, &storage_key, file_data).await?;

    // Update file size
    db::execute(&d1, "UPDATE attachments SET file_size = ?1 WHERE id = ?2", &[db::val_i64(file_size), db::val(att_id)])
        .await?;

    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

/// GET /api/ciphers/:cipher_id/attachment/:att_id
pub async fn get(req: Request, env: &Env, cipher_id: &str, att_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    accessible_cipher(cipher_id, &claims.sub, Level::Read, &d1).await?;

    let att = find(&d1, cipher_id, att_id).await?;
    let response = attachment_json(&att, env)?;
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// GET /attachments/:cipher_id/:att_id?token= - the link handed out in cipher responses.
pub async fn download(req: Request, env: &Env, cipher_id: &str, att_id: &str) -> Result<Response> {
    let url = req.url().map_err(|e| Error::internal(e.to_string()))?;
    let token = url
        .query_pairs()
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v.to_string())
        .ok_or_else(|| Error::unauthorized("Download token required"))?;
    let claims: AttachmentClaims = auth::decode_jwt(&token, &format!("{}|attachment", get_domain(env)), env)?;
    if claims.sub != cipher_id || claims.file != att_id {
        return Err(Error::unauthorized("Invalid download token"));
    }

    let bytes = crate::storage::get(env, &format!("attachments/{}/{}", cipher_id, att_id))
        .await?
        .ok_or_else(|| Error::not_found("File not found"))?;
    let mut resp = Response::from_bytes(bytes).map_err(|e| Error::internal(e.to_string()))?;
    let _ = resp.headers_mut().set("Content-Type", "application/octet-stream");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    Ok(resp)
}

async fn find(d1: &worker::D1Database, cipher_id: &str, att_id: &str) -> Result<AttachmentRow> {
    db::query_one(
        d1,
        "SELECT * FROM attachments WHERE id = ?1 AND cipher_uuid = ?2",
        &[db::val(att_id), db::val(cipher_id)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Attachment not found"))
}

/// DELETE /api/ciphers/:cipher_id/attachment/:att_id
pub async fn delete(req: Request, env: &Env, cipher_id: &str, att_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    accessible_cipher(cipher_id, &claims.sub, Level::Write, &d1).await?;

    // Delete file from storage
    let _ = crate::storage::delete(env, &format!("attachments/{}/{}", cipher_id, att_id)).await;

    // Delete from D1
    db::execute(
        &d1,
        "DELETE FROM attachments WHERE id = ?1 AND cipher_uuid = ?2",
        &[db::val(att_id), db::val(cipher_id)],
    )
    .await?;

    // Update cipher revision
    db::execute(
        &d1,
        "UPDATE ciphers SET updated_at = ?1 WHERE uuid = ?2",
        &[db::val(&util::now_utc()), db::val(cipher_id)],
    )
    .await?;

    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

fn get_domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_else(|_| "https://vaultwarden.example.com".to_string())
}
