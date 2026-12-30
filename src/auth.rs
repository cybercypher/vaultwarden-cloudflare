#![allow(dead_code)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;
use worker::Env;

use crate::error::{Error, Result};

const JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
// = base64url({"alg":"HS256","typ":"JWT"})

/// HMAC keyed with the RSA_PRIVATE_KEY_PEM secret. RSA signing costs more CPU than the
/// Workers Free plan allows, and only this server ever verifies these tokens.
/// The secret keeps its old name so existing setups need no change.
fn get_mac(env: &Env) -> Result<Hmac<Sha256>> {
    let secret = env
        .secret("RSA_PRIVATE_KEY_PEM")
        .map_err(|_| Error::internal("RSA_PRIVATE_KEY_PEM secret not set"))?
        .to_string();
    if secret.len() < 32 {
        return Err(Error::internal("RSA_PRIVATE_KEY_PEM secret is too short"));
    }
    Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| Error::internal(format!("Invalid token key: {e}")))
}

/// Encode a JWT with HS256.
pub fn encode_jwt<T: Serialize>(claims: &T, env: &Env) -> Result<String> {
    let mut mac = get_mac(env)?;
    let payload = serde_json::to_vec(claims).map_err(|e| Error::internal(format!("JWT serialize: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
    let signing_input = format!("{JWT_HEADER_B64}.{payload_b64}");

    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Decode and verify a JWT with HS256.
pub fn decode_jwt<T: DeserializeOwned>(token: &str, issuer: &str, env: &Env) -> Result<T> {
    let mut mac = get_mac(env)?;

    let token = token.replace(char::is_whitespace, "");
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::unauthorized("Invalid token format"));
    }

    // Verify signature
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes =
        URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| Error::unauthorized("Invalid token signature encoding"))?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes).map_err(|_| Error::unauthorized("Token signature verification failed"))?;

    // Decode payload
    let payload_bytes =
        URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| Error::unauthorized("Invalid token payload encoding"))?;
    let claims: T = serde_json::from_slice(&payload_bytes).map_err(|_| Error::unauthorized("Invalid token payload"))?;

    // Verify header matches expected HS256
    if parts[0] != JWT_HEADER_B64 {
        return Err(Error::unauthorized("Invalid token algorithm"));
    }

    // Verify issuer and expiration (mandatory)
    let raw: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| Error::unauthorized("Invalid token payload structure"))?;
    let iss = raw.get("iss").and_then(|v| v.as_str()).ok_or_else(|| Error::unauthorized("Token missing issuer"))?;
    if iss != issuer {
        return Err(Error::unauthorized("Invalid token issuer"));
    }
    let exp = raw.get("exp").and_then(|v| v.as_i64()).ok_or_else(|| Error::unauthorized("Token missing expiration"))?;
    if exp < chrono::Utc::now().timestamp() {
        return Err(Error::unauthorized("Token has expired"));
    }

    Ok(claims)
}

// ============================================================================
// JWT Claims Structs
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginJwtClaims {
    pub nbf: i64,
    pub exp: i64,
    pub iss: String,
    pub sub: String, // user UUID
    pub premium: bool,
    pub name: String,
    pub email: String,
    pub email_verified: bool,
    pub sstamp: String, // security stamp
    pub device: String, // device UUID
    pub devicetype: String,
    pub client_id: String,
    pub scope: Vec<String>,
    pub amr: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshJwtClaims {
    pub nbf: i64,
    pub exp: i64,
    pub iss: String,
    pub sub: String,
    pub device: String,
    pub token: String, // refresh token identifier
    pub scope: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TwoFactorRememberClaims {
    pub nbf: i64,
    pub exp: i64,
    pub iss: String,
    pub sub: String,
    pub device: String,
}

/// Create login JWT claims.
pub fn make_login_claims(
    user_uuid: &str,
    email: &str,
    name: &str,
    device_uuid: &str,
    device_type: &str,
    security_stamp: &str,
    client_id: &str,
    scope: Vec<String>,
    access_validity_secs: i64,
    domain: &str,
) -> LoginJwtClaims {
    let now = chrono::Utc::now().timestamp();
    LoginJwtClaims {
        nbf: now,
        exp: now + access_validity_secs,
        iss: format!("{domain}|login"),
        sub: user_uuid.to_string(),
        premium: true,
        name: name.to_string(),
        email: email.to_string(),
        email_verified: true,
        sstamp: security_stamp.to_string(),
        device: device_uuid.to_string(),
        devicetype: device_type.to_string(),
        client_id: client_id.to_string(),
        scope,
        amr: vec!["Application".into()],
    }
}

/// Create refresh JWT claims.
pub fn make_refresh_claims(
    user_uuid: &str,
    device_uuid: &str,
    refresh_token: &str,
    scope: Vec<String>,
    refresh_validity_days: i64,
    domain: &str,
) -> RefreshJwtClaims {
    let now = chrono::Utc::now().timestamp();
    RefreshJwtClaims {
        nbf: now,
        exp: now + refresh_validity_days * 86400,
        iss: format!("{domain}|login"),
        sub: user_uuid.to_string(),
        device: device_uuid.to_string(),
        token: refresh_token.to_string(),
        scope,
    }
}

/// Decode a login access token.
pub fn decode_login(token: &str, domain: &str, env: &Env) -> Result<LoginJwtClaims> {
    let issuer = format!("{domain}|login");
    decode_jwt(token, &issuer, env)
}

/// Decode a refresh token.
pub fn decode_refresh(token: &str, domain: &str, env: &Env) -> Result<RefreshJwtClaims> {
    let issuer = format!("{domain}|login");
    decode_jwt(token, &issuer, env)
}

/// Extract user UUID from a Bearer token in the request.
pub fn get_auth_user(req: &worker::Request, domain: &str, env: &Env) -> Result<LoginJwtClaims> {
    let auth_header = req
        .headers()
        .get("Authorization")
        .map_err(|_| Error::unauthorized("Missing Authorization header"))?
        .ok_or_else(|| Error::unauthorized("Missing Authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| Error::unauthorized("Invalid Authorization header format"))?;

    decode_login(token, domain, env)
}

/// Validate that the token's user still exists, is enabled, and has not rotated the
/// security stamp (password change, KDF change, or deauthorization).
pub async fn validate_session(claims: &LoginJwtClaims, d1: &worker::D1Database) -> Result<()> {
    let user = crate::models::User::find_by_uuid(&claims.sub, d1)
        .await?
        .ok_or_else(|| Error::unauthorized("User not found"))?;

    if user.enabled == 0 || user.security_stamp != claims.sstamp {
        return Err(Error::unauthorized("Token has been invalidated. Please login again."));
    }
    Ok(())
}
