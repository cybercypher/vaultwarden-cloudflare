use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use worker::{Env, Request, Response};

use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::models::User;
use crate::util;

use super::otp_providers::{self, DUO_TYPE, YUBIKEY_TYPE};
use super::webauthn;

const TOTP_TYPE: i32 = 0; // Authenticator = 0
const EMAIL_TYPE: i32 = 1; // Email = 1
const REMEMBER_PROVIDER: i32 = 5;
const RECOVERY_PROVIDER: i32 = 8;
const REMEMBER_DAYS: i64 = 30;

// ============================================================================
// TOTP Implementation (RFC 6238)
// ============================================================================

fn generate_totp_secret() -> String {
    // Generate 20 bytes (160 bits) of randomness, encode as base32
    let bytes = crypto::get_random_bytes::<20>();
    base32_encode(&bytes)
}

fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits_left = 0;

    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            result.push(ALPHABET[idx] as char);
        }
    }

    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        result.push(ALPHABET[idx] as char);
    }

    result
}

fn base32_decode(data: &str) -> Option<Vec<u8>> {
    let data = data.to_uppercase().replace([' ', '-'], "");
    let mut result = Vec::new();
    let mut buffer: u64 = 0;
    let mut bits_left = 0;

    for ch in data.chars() {
        let val = match ch {
            'A'..='Z' => ch as u64 - 'A' as u64,
            '2'..='7' => ch as u64 - '2' as u64 + 26,
            '=' => continue,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            result.push((buffer >> bits_left) as u8);
        }
    }

    Some(result)
}

/// The time step the code belongs to, if it is valid.
fn verify_totp(secret: &str, code: &str, time_step: u64) -> Option<u64> {
    // Allow 1 time step of drift in either direction
    let now = chrono::Utc::now().timestamp() as u64;
    for offset in [-1i64, 0, 1] {
        let adjusted_time = (now as i64 + offset * time_step as i64) as u64;
        let counter = adjusted_time / time_step;
        let counter_bytes = counter.to_be_bytes();

        if let Some(key_bytes) = base32_decode(secret) {
            if let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&key_bytes) {
                mac.update(&counter_bytes);
                let result = mac.finalize().into_bytes();

                let off = (result[19] & 0x0f) as usize;
                let otp_code = ((result[off] as u32 & 0x7f) << 24)
                    | ((result[off + 1] as u32) << 16)
                    | ((result[off + 2] as u32) << 8)
                    | (result[off + 3] as u32);

                let expected = format!("{:06}", otp_code % 1_000_000);
                if crate::crypto::ct_eq(&expected, code) {
                    return Some(counter);
                }
            }
        }
    }
    None
}

// ============================================================================
// 2FA API Endpoints
// ============================================================================

/// GET /api/two-factor
pub async fn get_twofactor(req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct TF {
        uuid: String,
        atype: i32,
        enabled: i32,
    }

    let factors: Vec<TF> = db::query_all(
        &d1,
        "SELECT uuid, atype, enabled FROM twofactor WHERE user_uuid = ?1 AND atype < 1000",
        &[db::val(&claims.sub)],
    )
    .await?;

    let factor_list: Vec<Value> = factors
        .iter()
        .map(|f| {
            json!({
                "enabled": f.enabled != 0,
                "type": f.atype,
                "object": "twoFactorProvider",
            })
        })
        .collect();

    let response = json!({
        "data": factor_list,
        "object": "list",
        "continuationToken": Value::Null,
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/get-authenticator
pub async fn get_authenticator(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    // Check if already has TOTP
    #[derive(serde::Deserialize)]
    struct TF {
        data: String,
        enabled: i32,
    }
    let existing: Option<TF> = db::query_one(
        &d1,
        "SELECT data, enabled FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(TOTP_TYPE)],
    )
    .await?;

    let (key, enabled) = if let Some(tf) = existing {
        (tf.data, tf.enabled != 0)
    } else {
        (generate_totp_secret(), false)
    };

    let response = json!({
        "enabled": enabled,
        "key": key,
        "object": "twoFactorAuthenticator",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/authenticator
pub async fn activate_authenticator(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    let key = body["key"].as_str().ok_or_else(|| Error::bad_request("key required"))?;
    let token = body["token"].as_str().ok_or_else(|| Error::bad_request("token required"))?;

    // Verify the TOTP token matches the key
    if verify_totp(key, token, 30).is_none() {
        return Err(Error::bad_request("Invalid TOTP token. Make sure your authenticator app is set up correctly."));
    }

    // Upsert twofactor record
    let tf_uuid = util::get_uuid();
    db::execute(
        &d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(TOTP_TYPE)],
    )
    .await?;
    db::execute(
        &d1,
        "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES (?1, ?2, ?3, 1, ?4, 0)",
        &[db::val(&tf_uuid), db::val(&claims.sub), db::val_i32(TOTP_TYPE), db::val(key)],
    )
    .await?;

    ensure_recovery_code(&claims.sub, &d1).await?;

    let response = json!({
        "enabled": true,
        "key": key,
        "object": "twoFactorAuthenticator",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/disable
pub async fn disable_twofactor(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    let tf_type = body["type"].as_i64().ok_or_else(|| Error::bad_request("type required"))? as i32;

    db::execute(
        &d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(tf_type)],
    )
    .await?;
    crate::api::policies::enforce_two_factor(&claims.sub, &d1).await?;

    let response = json!({
        "enabled": false,
        "type": tf_type,
        "object": "twoFactorProvider",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// DELETE /api/two-factor/authenticator
pub async fn disable_authenticator(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    db::execute(
        &d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(TOTP_TYPE)],
    )
    .await?;
    crate::api::policies::enforce_two_factor(&claims.sub, &d1).await?;

    Ok(Response::from_json(&json!({"enabled": false, "type": TOTP_TYPE, "object": "twoFactorProvider"}))?)
}

/// POST /api/two-factor/get-recover
pub async fn get_recover(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    let user = User::find_by_uuid(&claims.sub, &d1).await?.ok_or_else(|| Error::not_found("User not found"))?;

    let response = json!({
        "code": user.totp_recover,
        "object": "twoFactorRecover",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/get-email
pub async fn get_email(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    #[derive(serde::Deserialize)]
    struct TF {
        data: String,
        enabled: i32,
    }
    let existing: Option<TF> = db::query_one(
        &d1,
        "SELECT data, enabled FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(EMAIL_TYPE)],
    )
    .await?;

    let user = User::find_by_uuid(&claims.sub, &d1).await?.ok_or_else(|| Error::not_found("User not found"))?;

    let (email, enabled) = if let Some(tf) = existing {
        (tf.data, tf.enabled != 0)
    } else {
        (user.email.clone(), false)
    };

    let response = json!({
        "email": email,
        "enabled": enabled,
        "object": "twoFactorEmail",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// PUT /api/two-factor/email
pub async fn activate_email(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;

    let email = body["email"].as_str().ok_or_else(|| Error::bad_request("email required"))?;
    let token = body["token"].as_str().ok_or_else(|| Error::bad_request("token required"))?;

    // Verify the token against KV stored token
    let kv = env.kv("KV").map_err(|e| Error::internal(e.to_string()))?;
    let stored_token = kv
        .get(&format!("2fa_email_{}_{}", claims.sub, email))
        .text()
        .await
        .map_err(|e| Error::internal(e.to_string()))?;

    if !stored_token.as_ref().map(|s| crate::crypto::ct_eq(s, token)).unwrap_or(false) {
        return Err(Error::bad_request("Invalid token"));
    }

    // Upsert email 2FA
    let tf_uuid = util::get_uuid();
    db::execute(
        &d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&claims.sub), db::val_i32(EMAIL_TYPE)],
    )
    .await?;
    db::execute(
        &d1,
        "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES (?1, ?2, ?3, 1, ?4, 0)",
        &[db::val(&tf_uuid), db::val(&claims.sub), db::val_i32(EMAIL_TYPE), db::val(email)],
    )
    .await?;
    ensure_recovery_code(&claims.sub, &d1).await?;

    let response = json!({
        "email": email,
        "enabled": true,
        "object": "twoFactorEmail",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/send-email-login
pub async fn send_email_login(mut req: Request, env: &Env) -> Result<Response> {
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let email = body["email"].as_str().ok_or_else(|| Error::bad_request("email required"))?;

    let password_hash =
        body["masterPasswordHash"].as_str().ok_or_else(|| Error::bad_request("masterPasswordHash required"))?;

    let limit_key = crate::rate_limit::login_key(email);
    crate::rate_limit::hit(&d1, &limit_key).await?;
    let user = match User::find_by_email(email, &d1).await? {
        Some(user) if user.check_valid_password(password_hash) => user,
        _ => return Err(Error::bad_request("Username or password is incorrect.")),
    };
    // Not `clear`: that would let someone who knows the password reset the 2FA guess counter.
    crate::rate_limit::refund(&d1, &limit_key).await;

    // Check if email 2FA is enabled
    #[derive(serde::Deserialize)]
    struct TF {
        data: String,
    }
    let tf: Option<TF> = db::query_one(
        &d1,
        "SELECT data FROM twofactor WHERE user_uuid = ?1 AND atype = ?2 AND enabled = 1",
        &[db::val(&user.uuid), db::val_i32(EMAIL_TYPE)],
    )
    .await?;

    if let Some(tf) = tf {
        let token = email_code();

        // Store in KV with 15-minute expiration
        let kv = env.kv("KV").map_err(|e| Error::internal(e.to_string()))?;
        kv.put(&format!("2fa_email_{}_{}", user.uuid, tf.data), &token)
            .map_err(|e| Error::internal(e.to_string()))?
            .expiration_ttl(900)
            .execute()
            .await
            .map_err(|e| Error::internal(e.to_string()))?;

        // Send the token via email
        let _ = crate::mail::send_2fa_token(env, &tf.data, &token).await;
    }

    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

/// POST /api/two-factor/send-email
pub async fn send_email(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    verify_password_from_body(&body, &claims.sub, &d1).await?;
    let email = body["email"].as_str().ok_or_else(|| Error::bad_request("email required"))?;
    if !crate::mail::can_send(env) {
        return Err(Error::bad_request("Email is not configured on this server"));
    }

    let token = email_code();

    let kv = env.kv("KV").map_err(|e| Error::internal(e.to_string()))?;
    kv.put(&format!("2fa_email_{}_{}", claims.sub, email), &token)
        .map_err(|e| Error::internal(e.to_string()))?
        .expiration_ttl(900)
        .execute()
        .await
        .map_err(|e| Error::internal(e.to_string()))?;

    crate::mail::send_2fa_token(env, email, &token).await?;

    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

/// GET /api/two-factor/get-device-verification-settings
pub fn get_device_verification_settings() -> Result<Response> {
    let response = json!({
        "isDeviceVerificationSectionEnabled": false,
        "unknownDeviceVerificationEnabled": false,
        "object": "deviceVerificationSettings",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

// ============================================================================
// 2FA Verification for Login Flow
// ============================================================================

/// What the token request said about two-factor login.
pub struct Attempt<'a> {
    pub token: Option<&'a str>,
    pub provider: Option<i32>,
    pub remember: bool,
    pub device: &'a str,
    /// client_id of the app logging in; Duo sends the user back to it.
    pub client: &'a str,
}

#[derive(serde::Deserialize)]
struct Factor {
    atype: i32,
    data: String,
}

pub async fn ensure_recovery_code(user_uuid: &str, d1: &worker::D1Database) -> Result<()> {
    let code = crypto::get_random_string_alphanum(32);
    db::execute(
        d1,
        "UPDATE users SET totp_recover = ?1 WHERE uuid = ?2 AND totp_recover IS NULL",
        &[db::val(&code), db::val(user_uuid)],
    )
    .await
}

/// Tied to the security stamp, so "log out everywhere" also forgets remembered devices.
fn remember_issuer(user: &User, env: &Env) -> String {
    format!("{}|2faremember|{}", get_domain(env), user.security_stamp)
}

fn remember_token(user: &User, device: &str, env: &Env) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    auth::encode_jwt(
        &auth::TwoFactorRememberClaims {
            nbf: now,
            exp: now + REMEMBER_DAYS * 86_400,
            iss: remember_issuer(user, env),
            sub: user.uuid.clone(),
            device: device.to_string(),
        },
        env,
    )
}

/// The "two factor required" answer that makes clients show their second-factor screen.
async fn challenge_error(
    user: &User,
    factors: &[Factor],
    attempt: &Attempt<'_>,
    d1: &worker::D1Database,
    env: &Env,
) -> Result<Error> {
    let mut providers = serde_json::Map::new();
    for factor in factors {
        let details = match factor.atype {
            EMAIL_TYPE => json!({"Email": obscure_email(&factor.data)}),
            webauthn::TYPE => webauthn::login_options(&user.uuid, d1, env).await?,
            YUBIKEY_TYPE => otp_providers::yubikey_details(&factor.data),
            DUO_TYPE => otp_providers::duo_details(&factor.data, user, attempt.client, attempt.device, d1, env).await?,
            _ => Value::Null,
        };
        providers.insert(factor.atype.to_string(), details);
    }
    Ok(Error::with_body(
        json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": factors.iter().map(|f| f.atype.to_string()).collect::<Vec<_>>(),
            "TwoFactorProviders2": providers,
            "MasterPasswordPolicy": {"Object": "masterPasswordPolicy"},
        }),
        400,
    ))
}

fn obscure_email(email: &str) -> String {
    let (name, domain) = email.split_once('@').unwrap_or((email, ""));
    let shown: String = name.chars().take(2).collect();
    format!("{shown}***@{domain}")
}

/// Check the second factor, if the user has one.
/// Returns a "remember this device" token when the client asked for one.
pub async fn verify_2fa(
    user: &User,
    attempt: Attempt<'_>,
    d1: &worker::D1Database,
    env: &Env,
) -> Result<Option<String>> {
    let factors: Vec<Factor> = db::query_all(
        d1,
        "SELECT atype, data FROM twofactor WHERE user_uuid = ?1 AND enabled = 1 AND atype < 1000",
        &[db::val(&user.uuid)],
    )
    .await?;

    if factors.is_empty() {
        return Ok(None);
    }

    let Some(token) = attempt.token else {
        return Err(challenge_error(user, &factors, &attempt, d1, env).await?);
    };
    let provider = attempt.provider.unwrap_or(TOTP_TYPE);
    let factor = factors.iter().find(|f| f.atype == provider);

    match (provider, factor) {
        (REMEMBER_PROVIDER, _) => {
            let claims = auth::decode_jwt::<auth::TwoFactorRememberClaims>(token, &remember_issuer(user, env), env);
            if claims.is_ok_and(|c| c.sub == user.uuid && c.device == attempt.device) {
                return Ok(None);
            }
            // Expired or revoked: ask for the second factor again.
            return Err(challenge_error(user, &factors, &attempt, d1, env).await?);
        }
        (RECOVERY_PROVIDER, _) => {
            let entered = token.replace(' ', "").to_lowercase();
            let matches = user.totp_recover.as_ref().is_some_and(|code| crypto::ct_eq(code.to_lowercase(), &entered));
            if !matches {
                return Err(Error::bad_request("Recovery code is incorrect."));
            }
            db::batch(
                d1,
                vec![
                    ("DELETE FROM twofactor WHERE user_uuid = ?1", vec![db::val(&user.uuid)]),
                    ("UPDATE users SET totp_recover = NULL WHERE uuid = ?1", vec![db::val(&user.uuid)]),
                ],
            )
            .await?;
            crate::api::policies::enforce_two_factor(&user.uuid, d1).await?;
            return Ok(None);
        }
        (TOTP_TYPE, Some(tf)) => {
            let step = verify_totp(&tf.data, token, 30).ok_or_else(|| Error::bad_request("Invalid TOTP token"))?;
            // Each code works once: only a later time step than the last one is taken.
            let fresh: Option<Value> = db::query_one(
                d1,
                "UPDATE twofactor SET last_used = ?1
                 WHERE user_uuid = ?2 AND atype = ?3 AND last_used < ?1 RETURNING uuid",
                &[db::val_i64(step as i64), db::val(&user.uuid), db::val_i32(TOTP_TYPE)],
            )
            .await?;
            if fresh.is_none() {
                return Err(Error::bad_request("Invalid TOTP token"));
            }
        }
        (EMAIL_TYPE, Some(tf)) => {
            let kv = env.kv("KV").map_err(|e| Error::internal(e.to_string()))?;
            let key = format!("2fa_email_{}_{}", user.uuid, tf.data);
            let stored = kv.get(&key).text().await.map_err(|e| Error::internal(e.to_string()))?;
            if !stored.is_some_and(|s| crypto::ct_eq(s, token)) {
                return Err(Error::bad_request("Invalid email token"));
            }
            let _ = kv.delete(&key).await;
        }
        (webauthn::TYPE, Some(_)) => webauthn::verify_login(&user.uuid, token, d1, env).await?,
        (YUBIKEY_TYPE, Some(tf)) => otp_providers::verify_yubikey(&tf.data, token, env).await?,
        (DUO_TYPE, Some(tf)) => otp_providers::verify_duo(&tf.data, user, token, attempt.device, d1, env).await?,
        _ => return Err(Error::bad_request("Unsupported 2FA provider")),
    }

    if attempt.remember {
        return Ok(Some(remember_token(user, attempt.device, env)?));
    }
    Ok(None)
}

// ============================================================================
// Helpers
// ============================================================================

fn email_code() -> String {
    let random = u32::from_be_bytes(crypto::get_random_bytes::<4>());
    format!("{:06}", random % 1_000_000)
}

async fn verify_password_from_body(body: &Value, user_uuid: &str, d1: &worker::D1Database) -> Result<()> {
    let hash = body["masterPasswordHash"].as_str().ok_or_else(|| Error::bad_request("masterPasswordHash required"))?;
    let user = User::find_by_uuid(user_uuid, d1).await?.ok_or_else(|| Error::not_found("User not found"))?;
    if !user.check_valid_password(hash) {
        return Err(Error::bad_request("Invalid password"));
    }
    Ok(())
}

fn get_domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_else(|_| "https://vaultwarden.example.com".to_string())
}
