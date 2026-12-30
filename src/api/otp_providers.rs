//! Second factors checked by an outside service: YubiKey OTP (Yubico) and Duo Universal Prompt.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha512, Sha512_256};
use worker::{D1Database, Env, Fetch, Headers, Method, Request, RequestInit, Response};

use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::models::User;
use crate::util;

pub const DUO_TYPE: i32 = 2;
pub const YUBIKEY_TYPE: i32 = 3;
/// Pending Duo logins. Types from 1000 up are internal, never a login provider.
const DUO_CONTEXT_TYPE: i32 = 1005;
const DUO_SECONDS: i64 = 300;
const YUBIKEY_ID_LENGTH: usize = 12;

async fn verified_user(req: &mut Request, env: &Env) -> Result<(User, Value, D1Database)> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let user = User::find_by_uuid(&claims.sub, &d1).await?.ok_or_else(|| Error::not_found("User not found"))?;
    let hash = body["masterPasswordHash"].as_str().ok_or_else(|| Error::bad_request("masterPasswordHash required"))?;
    if !user.check_valid_password(hash) {
        return Err(Error::bad_request("Invalid password"));
    }
    Ok((user, body, d1))
}

async fn load<T: serde::de::DeserializeOwned>(user_uuid: &str, atype: i32, d1: &D1Database) -> Result<Option<T>> {
    #[derive(Deserialize)]
    struct Row {
        data: String,
    }
    let row: Option<Row> = db::query_one(
        d1,
        "SELECT data FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(user_uuid), db::val_i32(atype)],
    )
    .await?;
    Ok(match row {
        Some(row) => Some(serde_json::from_str(&row.data)?),
        None => None,
    })
}

async fn save<T: Serialize>(user_uuid: &str, atype: i32, enabled: bool, data: &T, d1: &D1Database) -> Result<()> {
    db::batch(
        d1,
        vec![
            ("DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2", vec![db::val(user_uuid), db::val_i32(atype)]),
            (
                "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                vec![
                    db::val(&util::get_uuid()),
                    db::val(user_uuid),
                    db::val_i32(atype),
                    db::val_i32(i32::from(enabled)),
                    db::val(&serde_json::to_string(data)?),
                ],
            ),
        ],
    )
    .await
}

async fn fetch_text(url: &str, method: Method, form: Option<String>) -> Result<(u16, String)> {
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(form) = form {
        let headers = Headers::new();
        headers.set("Content-Type", "application/x-www-form-urlencoded")?;
        init.with_headers(headers);
        init.with_body(Some(wasm_bindgen::JsValue::from_str(&form)));
    }
    let request = Request::new_with_init(url, &init)?;
    let mut response = Fetch::Request(request).send().await?;
    Ok((response.status_code(), response.text().await?))
}

// ============================================================================
// YubiKey OTP
// ============================================================================

#[derive(Serialize, Deserialize, Default)]
struct YubiKeys {
    keys: Vec<String>,
    nfc: bool,
}

fn yubico_credentials(env: &Env) -> Result<(String, Vec<u8>)> {
    let not_configured = || Error::bad_request("YubiKey is not configured on this server");
    let id = env.var("YUBICO_CLIENT_ID").map(|v| v.to_string()).map_err(|_| not_configured())?;
    let secret = env.secret("YUBICO_SECRET_KEY").map(|v| v.to_string()).map_err(|_| not_configured())?;
    Ok((id, STANDARD.decode(secret.trim()).map_err(|_| not_configured())?))
}

fn hmac_sha1(key: &[u8], message: &str) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).map_err(|e| Error::internal(e.to_string()))?;
    mac.update(message.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Ask Yubico whether this one-time password is genuine and unused.
async fn check_otp(otp: &str, env: &Env) -> Result<()> {
    let invalid = || Error::bad_request("Invalid YubiKey OTP");
    if !(32..=48).contains(&otp.len()) || !otp.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(invalid());
    }
    let (client_id, secret) = yubico_credentials(env)?;
    let server = env
        .var("YUBICO_SERVER")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "https://api.yubico.com/wsapi/2.0/verify".to_string());
    let nonce = crypto::get_random_string_alphanum(32);
    // Parameters are signed in alphabetical order.
    let query = format!("id={client_id}&nonce={nonce}&otp={otp}");
    let signature = STANDARD.encode(hmac_sha1(&secret, &query)?);
    let signature = signature.replace('+', "%2B").replace('=', "%3D").replace('/', "%2F");

    let (status, body) = fetch_text(&format!("{server}?{query}&h={signature}"), Method::Get, None).await?;
    if status != 200 {
        return Err(Error::bad_request("Yubico could not be reached"));
    }
    let mut fields: Vec<(&str, &str)> = body.lines().filter_map(|line| line.trim().split_once('=')).collect();
    fields.sort_unstable_by_key(|(name, _)| *name);
    let value = |name: &str| fields.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);

    let signed: Vec<String> = fields.iter().filter(|(k, _)| *k != "h").map(|(k, v)| format!("{k}={v}")).collect();
    let expected = STANDARD.encode(hmac_sha1(&secret, &signed.join("&"))?);
    let genuine = value("h").is_some_and(|h| crypto::ct_eq(h, &expected))
        && value("nonce") == Some(nonce.as_str())
        && value("otp") == Some(otp)
        && value("status") == Some("OK");
    if genuine {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn yubikey_response(data: &YubiKeys) -> Result<Response> {
    let mut response = json!({"enabled": !data.keys.is_empty(), "nfc": data.nfc, "object": "twoFactorU2f"});
    for slot in 1..=5 {
        response[format!("key{slot}")] = json!(data.keys.get(slot - 1));
    }
    Ok(Response::from_json(&response)?)
}

/// POST /api/two-factor/get-yubikey
pub async fn get_yubikey(mut req: Request, env: &Env) -> Result<Response> {
    let (user, _, d1) = verified_user(&mut req, env).await?;
    yubico_credentials(env)?;
    yubikey_response(&load(&user.uuid, YUBIKEY_TYPE, &d1).await?.unwrap_or_default())
}

/// PUT /api/two-factor/yubikey
pub async fn put_yubikey(mut req: Request, env: &Env) -> Result<Response> {
    let (user, body, d1) = verified_user(&mut req, env).await?;
    let current: YubiKeys = load(&user.uuid, YUBIKEY_TYPE, &d1).await?.unwrap_or_default();

    let mut data = YubiKeys {
        keys: Vec::new(),
        nfc: body["nfc"].as_bool().unwrap_or(false),
    };
    for slot in 1..=5 {
        let Some(entry) = body[format!("key{slot}")].as_str().map(str::trim).filter(|k| !k.is_empty()) else {
            continue;
        };
        // An unchanged slot comes back as the stored 12 character id; anything else must be a fresh OTP.
        if !current.keys.iter().any(|k| k == entry) {
            check_otp(entry, env).await?;
        }
        data.keys.push(entry.chars().take(YUBIKEY_ID_LENGTH).collect());
    }
    if data.keys.is_empty() {
        return Err(Error::bad_request("A key is required"));
    }

    save(&user.uuid, YUBIKEY_TYPE, true, &data, &d1).await?;
    super::twofactor::ensure_recovery_code(&user.uuid, &d1).await?;
    yubikey_response(&data)
}

pub fn yubikey_details(data: &str) -> Value {
    let nfc = serde_json::from_str::<YubiKeys>(data).is_ok_and(|d| d.nfc);
    json!({"Nfc": nfc})
}

pub async fn verify_yubikey(data: &str, otp: &str, env: &Env) -> Result<()> {
    let registered: YubiKeys = serde_json::from_str(data)?;
    if !registered.keys.iter().any(|id| otp.get(..YUBIKEY_ID_LENGTH) == Some(id.as_str())) {
        return Err(Error::bad_request("This YubiKey is not registered"));
    }
    check_otp(otp, env).await
}

// ============================================================================
// Duo Universal Prompt (OIDC): https://duo.com/docs/oauthapi
// ============================================================================

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct DuoKeys {
    client_id: String,
    client_secret: String,
    host: String,
}

#[derive(Serialize, Deserialize)]
struct DuoContext {
    state: String,
    nonce: String,
    client: String,
    expires: i64,
}

/// The server calls this host, so only Duo's own domains are accepted.
fn duo_base(host: &str, env: &Env) -> Result<String> {
    if let Ok(base) = env.var("DUO_API_BASE") {
        return Ok(base.to_string());
    }
    let valid = host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && (host.ends_with(".duosecurity.com") || host.ends_with(".duofederal.com"));
    if valid {
        Ok(format!("https://{host}"))
    } else {
        Err(Error::bad_request("The Duo API hostname must end in .duosecurity.com or .duofederal.com"))
    }
}

fn hmac_sha512(key: &[u8], message: &str) -> Result<Hmac<Sha512>> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).map_err(|e| Error::internal(e.to_string()))?;
    mac.update(message.as_bytes());
    Ok(mac)
}

fn sign_jwt(claims: &Value, secret: &str) -> Result<String> {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS512","typ":"JWT"}"#);
    let message = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let signature = hmac_sha512(secret.as_bytes(), &message)?.finalize().into_bytes();
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// Claims of a HS512 token signed with `secret`. The signature is always checked as HS512.
fn read_jwt(token: &str, secret: &str) -> Option<Value> {
    let (message, signature) = token.rsplit_once('.')?;
    let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
    hmac_sha512(secret.as_bytes(), message).ok()?.verify_slice(&signature).ok()?;
    let (_, payload) = message.split_once('.')?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn client_assertion(keys: &DuoKeys, audience: &str) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    sign_jwt(
        &json!({
            "iss": keys.client_id,
            "sub": keys.client_id,
            "aud": audience,
            "jti": crypto::get_random_string_alphanum(48),
            "iat": now,
            "exp": now + DUO_SECONDS,
        }),
        &keys.client_secret,
    )
}

fn form(pairs: &[(&str, &str)]) -> Result<String> {
    serde_urlencoded::to_string(pairs).map_err(|e| Error::internal(e.to_string()))
}

async fn health_check(keys: &DuoKeys, env: &Env) -> Result<()> {
    let url = format!("{}/oauth/v1/health_check", duo_base(&keys.host, env)?);
    let body = form(&[("client_assertion", &client_assertion(keys, &url)?), ("client_id", &keys.client_id)])?;
    let (status, text) = fetch_text(&url, Method::Post, Some(body)).await?;
    let healthy = status == 200 && serde_json::from_str::<Value>(&text).is_ok_and(|v| v["stat"] == "OK");
    if healthy {
        Ok(())
    } else {
        Err(Error::bad_request("Duo rejected these keys or is unavailable"))
    }
}

fn duo_response(keys: Option<&DuoKeys>) -> Result<Response> {
    let masked = keys.map(|k| format!("{}{}", k.client_secret.chars().take(4).collect::<String>(), "*".repeat(36)));
    Ok(Response::from_json(&json!({
        "enabled": keys.is_some(),
        "host": keys.map(|k| &k.host),
        "clientId": keys.map(|k| &k.client_id),
        "clientSecret": masked,
        "object": "twoFactorDuo",
    }))?)
}

/// POST /api/two-factor/get-duo
pub async fn get_duo(mut req: Request, env: &Env) -> Result<Response> {
    let (user, _, d1) = verified_user(&mut req, env).await?;
    duo_response(load::<DuoKeys>(&user.uuid, DUO_TYPE, &d1).await?.as_ref())
}

/// PUT /api/two-factor/duo
pub async fn put_duo(mut req: Request, env: &Env) -> Result<Response> {
    let (user, body, d1) = verified_user(&mut req, env).await?;
    let field = |name: &str| {
        body[name]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .ok_or_else(|| Error::bad_request(format!("{name} required")))
    };
    let keys = DuoKeys {
        client_id: field("clientId")?,
        client_secret: field("clientSecret")?,
        host: field("host")?.to_lowercase(),
    };
    health_check(&keys, env).await?;
    save(&user.uuid, DUO_TYPE, true, &keys, &d1).await?;
    super::twofactor::ensure_recovery_code(&user.uuid, &d1).await?;
    duo_response(Some(&keys))
}

fn redirect_uri(client: &str, env: &Env) -> String {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let client: String = client.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    format!("{}/duo-redirect-connector.html?client={client}", domain.trim_end_matches('/'))
}

/// Ties the nonce to the device that started the login.
fn bound_nonce(nonce: &str, device: &str) -> String {
    hex::encode(Sha512_256::digest(format!("{nonce}{device}").as_bytes()))
}

/// The Duo page the client has to open, sent with the "2FA required" answer.
pub async fn duo_details(
    data: &str,
    user: &User,
    client: &str,
    device: &str,
    d1: &D1Database,
    env: &Env,
) -> Result<Value> {
    let keys: DuoKeys = serde_json::from_str(data)?;
    health_check(&keys, env).await?;

    let context = DuoContext {
        state: crypto::get_random_string_alphanum(48),
        nonce: crypto::get_random_string_alphanum(48),
        client: client.to_string(),
        expires: chrono::Utc::now().timestamp() + DUO_SECONDS,
    };
    save(&user.uuid, DUO_CONTEXT_TYPE, false, &context, d1).await?;

    let base = duo_base(&keys.host, env)?;
    let request = sign_jwt(
        &json!({
            "response_type": "code",
            "scope": "openid",
            "client_id": keys.client_id,
            "redirect_uri": redirect_uri(client, env),
            "state": context.state,
            "nonce": bound_nonce(&context.nonce, device),
            "duo_uname": user.email,
            "iss": keys.client_id,
            "aud": base,
            "exp": context.expires,
        }),
        &keys.client_secret,
    )?;
    let query = form(&[("response_type", "code"), ("client_id", &keys.client_id), ("request", &request)])?;
    Ok(json!({"AuthUrl": format!("{base}/oauth/v1/authorize?{query}")}))
}

/// `token` is "code|state", as Duo handed it to the redirect page.
pub async fn verify_duo(data: &str, user: &User, token: &str, device: &str, d1: &D1Database, env: &Env) -> Result<()> {
    let invalid = || Error::bad_request("Duo verification failed");
    let keys: DuoKeys = serde_json::from_str(data)?;
    let (code, state) = token.split_once('|').filter(|(c, _)| !c.is_empty()).ok_or_else(invalid)?;

    // One answer per login attempt.
    let context: DuoContext = load(&user.uuid, DUO_CONTEXT_TYPE, d1).await?.ok_or_else(invalid)?;
    db::execute(
        d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(&user.uuid), db::val_i32(DUO_CONTEXT_TYPE)],
    )
    .await?;
    if context.expires < chrono::Utc::now().timestamp() || !crypto::ct_eq(&context.state, state) {
        return Err(invalid());
    }

    let url = format!("{}/oauth/v1/token", duo_base(&keys.host, env)?);
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &redirect_uri(&context.client, env)),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", &client_assertion(&keys, &url)?),
    ])?;
    let (status, text) = fetch_text(&url, Method::Post, Some(body)).await?;
    if status != 200 {
        return Err(invalid());
    }
    let id_token = serde_json::from_str::<Value>(&text)?;
    let claims = id_token["id_token"].as_str().and_then(|t| read_jwt(t, &keys.client_secret)).ok_or_else(invalid)?;

    let now = chrono::Utc::now().timestamp();
    let genuine = claims["iss"].as_str() == Some(url.as_str())
        && claims["aud"].as_str() == Some(keys.client_id.as_str())
        && claims["exp"].as_i64().is_some_and(|exp| exp > now)
        && claims["preferred_username"].as_str() == Some(user.email.as_str())
        && claims["nonce"].as_str().is_some_and(|n| crypto::ct_eq(n, bound_nonce(&context.nonce, device)));
    if genuine {
        Ok(())
    } else {
        Err(invalid())
    }
}
