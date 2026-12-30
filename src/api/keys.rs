//! Account keys, email change and account key rotation.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::api::ciphers::apply_cipher_data;
use crate::api::vault::{d1, domain, AttachmentRow};
use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::models::cipher::Cipher;
use crate::models::{Device, User};
use crate::util;

async fn current_user(req: &Request, env: &Env, d1: &D1Database) -> Result<User> {
    let claims = auth::get_auth_user(req, &domain(env), env)?;
    User::find_by_uuid(&claims.sub, d1).await?.ok_or_else(|| Error::not_found("User not found"))
}

fn respond(value: &Value) -> Result<Response> {
    Response::from_json(value).map_err(|e| Error::internal(e.to_string()))
}

fn empty() -> Result<Response> {
    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

async fn body(req: &mut Request) -> Result<Value> {
    req.json().await.map_err(|e| Error::bad_request(e.to_string()))
}

fn text<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    value.as_str().filter(|s| !s.is_empty()).ok_or_else(|| Error::bad_request(format!("{what} is required")))
}

fn server_iterations(env: &Env) -> u32 {
    env.var("PASSWORD_ITERATIONS").ok().and_then(|v| v.to_string().parse().ok()).unwrap_or(600_000)
}

/// GET /api/accounts/keys
pub async fn get_keys(req: Request, env: &Env) -> Result<Response> {
    let d1 = d1(env)?;
    let user = current_user(&req, env, &d1).await?;
    respond(&json!({
        "key": user.akey,
        "privateKey": user.private_key,
        "publicKey": user.public_key,
        "accountKeys": user.account_keys_json(),
        "object": "keys",
    }))
}

/// GET /api/users/:id/public-key and /api/users/:id/keys
pub async fn public_key(req: Request, env: &Env, user_id: &str) -> Result<Response> {
    let d1 = d1(env)?;
    auth::get_auth_user(&req, &domain(env), env)?;
    let user = User::find_by_uuid(user_id, &d1).await?;
    let public_key = user.and_then(|u| u.public_key).ok_or_else(|| Error::not_found("User has no public key"))?;
    respond(&json!({"userId": user_id, "publicKey": public_key, "object": "userKey"}))
}

/// POST /api/accounts/email-token
pub async fn email_token(mut req: Request, env: &Env) -> Result<Response> {
    let d1 = d1(env)?;
    let mut user = current_user(&req, env, &d1).await?;
    let data = body(&mut req).await?;
    if !user.check_valid_password(text(&data["masterPasswordHash"], "masterPasswordHash")?) {
        return Err(Error::bad_request("Invalid password"));
    }
    let new_email = text(&data["newEmail"], "newEmail")?.trim().to_lowercase();
    if User::find_by_email(&new_email, &d1).await?.is_some() {
        return Err(Error::bad_request("Email already in use"));
    }

    let token = format!("{:06}", u32::from_le_bytes(crypto::get_random_bytes::<4>()) % 1_000_000);
    if crate::mail::is_enabled(env) {
        let message = format!("Your email change code is {token}");
        crate::mail::send_email(env, &new_email, "Email change code", &message, &message).await.map_err(|_| {
            Error::bad_request("The code could not be sent. Configure email, or set MAIL_ENABLED to \"false\".")
        })?;
    }
    user.email_new = Some(new_email);
    user.email_new_token = Some(token);
    user.updated_at = util::now_utc();
    user.save(&d1).await?;
    empty()
}

/// POST /api/accounts/email
pub async fn change_email(mut req: Request, env: &Env) -> Result<Response> {
    let d1 = d1(env)?;
    let mut user = current_user(&req, env, &d1).await?;
    let data = body(&mut req).await?;
    if !user.check_valid_password(text(&data["masterPasswordHash"], "masterPasswordHash")?) {
        return Err(Error::bad_request("Invalid password"));
    }
    let new_email = text(&data["newEmail"], "newEmail")?.trim().to_lowercase();
    if User::find_by_email(&new_email, &d1).await?.is_some() {
        return Err(Error::bad_request("Email already in use"));
    }
    if user.email_new.as_deref() != Some(new_email.as_str()) {
        return Err(Error::bad_request("No matching email change is pending"));
    }
    // Without a mail server there is no code to check; the password above still applies.
    if crate::mail::is_enabled(env) {
        let token = data["token"].as_str().map(str::to_string).unwrap_or_else(|| data["token"].to_string());
        if user.email_new_token.as_deref() != Some(token.as_str()) {
            return Err(Error::bad_request("Invalid code"));
        }
    }

    // The email is the KDF salt, so the client sends a new hash and a re-wrapped key with it.
    let new_hash = text(&data["newMasterPasswordHash"], "newMasterPasswordHash")?;
    let key = text(&data["key"], "key")?;
    user.set_password(new_hash, user.password_hint.clone(), server_iterations(env));
    user.akey = key.to_string();
    user.email = new_email;
    user.email_new = None;
    user.email_new_token = None;
    user.security_stamp = util::get_uuid();
    user.updated_at = util::now_utc();
    user.save(&d1).await?;
    Device::delete_all_by_user(&user.uuid, &d1).await?;
    empty()
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// GET /api/accounts/key-management/key-rotation-data
pub async fn rotation_data(req: Request, env: &Env) -> Result<Response> {
    let d1 = d1(env)?;
    let user = current_user(&req, env, &d1).await?;

    let organizations: Vec<Value> = db::query_all(
        &d1,
        "SELECT o.uuid AS organizationId, o.name AS organizationName, o.public_key AS organizationPublicKey,
                'organizationPasswordResetKeyData' AS object
         FROM users_organizations uo JOIN organizations o ON o.uuid = uo.org_uuid
         WHERE uo.user_uuid = ?1 AND uo.reset_password_key IS NOT NULL AND o.public_key IS NOT NULL",
        &[db::val(&user.uuid)],
    )
    .await?;
    let emergency: Vec<Value> = db::query_all(
        &d1,
        "SELECT e.uuid AS id, u.uuid AS granteeId, u.name AS granteeName, u.email AS granteeEmail,
                u.public_key AS publicKey, 'emergencyAccessKeyData' AS object
         FROM emergency_access e JOIN users u ON u.uuid = e.grantee_uuid
         WHERE e.grantor_uuid = ?1 AND e.key_encrypted IS NOT NULL AND u.public_key IS NOT NULL",
        &[db::val(&user.uuid)],
    )
    .await?;

    respond(&json!({
        "organizationPasswordResetKeyData": organizations,
        "emergencyAccessKeyData": emergency,
        "trustedDeviceKeyData": [],
        "passkeyKeyData": [],
        "object": "keyRotationData",
    }))
}

/// Index submitted items by id, so each stored item can be matched to one.
fn by_id<'a>(list: &'a Value, field: &str) -> HashMap<&'a str, &'a Value> {
    list.as_array().into_iter().flatten().filter_map(|item| item[field].as_str().map(|id| (id, item))).collect()
}

fn missing(what: &str) -> Error {
    Error::bad_request(format!("Key rotation is missing {what}. Sync and try again."))
}

/// POST /api/accounts/key-management/rotate-user-account-keys
///
/// Replaces the user key and master password. Everything is checked before anything is
/// written, and the writes go in one batch: a half-rotated vault cannot be decrypted.
pub async fn rotate(mut req: Request, env: &Env) -> Result<Response> {
    let d1 = d1(env)?;
    let mut user = current_user(&req, env, &d1).await?;
    let data = body(&mut req).await?;

    let old_hash = text(&data["oldMasterKeyAuthenticationHash"], "oldMasterKeyAuthenticationHash")?;
    if !user.check_valid_password(old_hash) {
        return Err(Error::bad_request("Invalid password"));
    }

    let unlock = &data["accountUnlockData"];
    let password = &unlock["masterPasswordUnlockData"];
    let pick = |a: &str, b: &str| password[a].as_i64().or_else(|| password[b].as_i64());
    let same_kdf = pick("kdfType", "kdf") == Some(user.client_kdf_type.into())
        && pick("kdfIterations", "iterations") == Some(user.client_kdf_iter.into())
        && pick("kdfMemory", "memory") == user.client_kdf_memory.map(i64::from)
        && pick("kdfParallelism", "parallelism") == user.client_kdf_parallelism.map(i64::from);
    let email = text(&password["email"], "email")?.trim().to_lowercase();
    if !same_kdf || email != user.email {
        return Err(Error::bad_request("The master password unlock data is not valid for this account"));
    }
    if !unlock["v2UpgradeToken"].is_null() {
        return Err(Error::bad_request("This server does not support the v2 encryption upgrade"));
    }

    let keys = &data["accountKeys"];
    let pair = &keys["publicKeyEncryptionKeyPair"];
    let private_key = pair["wrappedPrivateKey"].as_str().or(keys["userKeyEncryptedAccountPrivateKey"].as_str());
    let private_key = private_key.filter(|k| !k.is_empty()).ok_or_else(|| missing("the private key"))?;
    let public_key = pair["publicKey"].as_str().or(keys["accountPublicKey"].as_str());
    if public_key != user.public_key.as_deref() {
        return Err(Error::bad_request("The public key must not change during rotation"));
    }

    let now = util::now_utc();
    let owner = [db::val(&user.uuid)];
    let mut statements = Vec::new();
    let account = &data["accountData"];

    let ciphers: Vec<Cipher> = db::query_all(&d1, "SELECT * FROM ciphers WHERE user_uuid = ?1", &owner).await?;
    let attachments: Vec<AttachmentRow> = db::query_all(
        &d1,
        "SELECT * FROM attachments WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ?1)",
        &owner,
    )
    .await?;
    let submitted = by_id(&account["ciphers"], "id");
    for mut cipher in ciphers {
        let item = submitted.get(cipher.uuid.as_str()).ok_or_else(|| missing("an item"))?;
        apply_cipher_data(&mut cipher, item)?;
        for att in attachments.iter().filter(|a| a.cipher_uuid == cipher.uuid) {
            let new = &item["attachments2"][att.id.as_str()];
            statements.push((
                "UPDATE attachments SET file_name = ?1, akey = ?2 WHERE id = ?3",
                vec![
                    db::val(text(&new["fileName"], "attachment fileName")?),
                    db::val(text(&new["key"], "attachment key")?),
                    db::val(&att.id),
                ],
            ));
        }
        cipher.updated_at = now.clone();
        statements.push(cipher.save_statement());
    }

    let folders: Vec<Id> = db::query_all(&d1, "SELECT uuid AS id FROM folders WHERE user_uuid = ?1", &owner).await?;
    let submitted = by_id(&account["folders"], "id");
    for folder in folders {
        let item = submitted.get(folder.id.as_str()).ok_or_else(|| missing("a folder"))?;
        statements.push((
            "UPDATE folders SET name = ?1, updated_at = ?2 WHERE uuid = ?3",
            vec![db::val(text(&item["name"], "folder name")?), db::val(&now), db::val(&folder.id)],
        ));
    }

    let sends: Vec<Id> = db::query_all(&d1, "SELECT uuid AS id FROM sends WHERE user_uuid = ?1", &owner).await?;
    let submitted = by_id(&account["sends"], "id");
    for send in sends {
        let item = submitted.get(send.id.as_str()).ok_or_else(|| missing("a Send"))?;
        statements.push((
            "UPDATE sends SET name = ?1, notes = ?2, akey = ?3, revision_date = ?4 WHERE uuid = ?5",
            vec![
                db::val(text(&item["name"], "Send name")?),
                db::val_opt(&item["notes"].as_str().map(str::to_string)),
                db::val(text(&item["key"], "Send key")?),
                db::val(&now),
                db::val(&send.id),
            ],
        ));
    }

    let emergency: Vec<Id> = db::query_all(
        &d1,
        "SELECT uuid AS id FROM emergency_access WHERE grantor_uuid = ?1 AND key_encrypted IS NOT NULL",
        &owner,
    )
    .await?;
    let submitted = by_id(&unlock["emergencyAccessUnlockData"], "id");
    for access in emergency {
        let item = submitted.get(access.id.as_str()).ok_or_else(|| missing("an emergency access key"))?;
        statements.push((
            "UPDATE emergency_access SET key_encrypted = ?1, updated_at = ?2 WHERE uuid = ?3",
            vec![db::val(text(&item["keyEncrypted"], "keyEncrypted")?), db::val(&now), db::val(&access.id)],
        ));
    }

    let enrolled: Vec<Id> = db::query_all(
        &d1,
        "SELECT org_uuid AS id FROM users_organizations WHERE user_uuid = ?1 AND reset_password_key IS NOT NULL",
        &owner,
    )
    .await?;
    let submitted = by_id(&unlock["organizationAccountRecoveryUnlockData"], "organizationId");
    for org in enrolled {
        let item = submitted.get(org.id.as_str()).ok_or_else(|| missing("an account recovery key"))?;
        statements.push((
            "UPDATE users_organizations SET reset_password_key = ?1 WHERE user_uuid = ?2 AND org_uuid = ?3",
            vec![db::val(text(&item["resetPasswordKey"], "resetPasswordKey")?), db::val(&user.uuid), db::val(&org.id)],
        ));
    }

    let new_hash = text(&password["masterKeyAuthenticationHash"], "masterKeyAuthenticationHash")?;
    let new_key = text(&password["masterKeyEncryptedUserKey"], "masterKeyEncryptedUserKey")?;
    let hint = password["masterPasswordHint"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    user.set_password(new_hash, hint, server_iterations(env));
    statements.push((
        "UPDATE users SET password_hash = ?1, salt = ?2, password_iterations = ?3, password_hint = ?4,
             akey = ?5, private_key = ?6, security_stamp = ?7, updated_at = ?8 WHERE uuid = ?9",
        vec![
            db::val(&user.password_hash),
            db::val(&user.salt),
            db::val_i32(user.password_iterations),
            db::val_opt(&user.password_hint),
            db::val(new_key),
            db::val(private_key),
            db::val(&util::get_uuid()),
            db::val(&now),
            db::val(&user.uuid),
        ],
    ));
    statements.push(("DELETE FROM devices WHERE user_uuid = ?1", vec![db::val(&user.uuid)]));

    db::batch(&d1, statements).await?;
    empty()
}
