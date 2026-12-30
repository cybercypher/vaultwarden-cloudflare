//! Push notifications to the mobile apps through Bitwarden's relay, following upstream Vaultwarden.
//! Off unless PUSH_ENABLED is "true" with an installation id and key from https://bitwarden.com/host.
//! The relay only receives ids and dates, never vault contents.

use std::cell::RefCell;

use serde::Deserialize;
use serde_json::{json, Value};
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, Env, Fetch, Headers, Method, Request, RequestInit, Response};

use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::rate_limit;
use crate::util;

const ANDROID: i32 = 0;
const IOS: i32 = 1;

thread_local! {
    /// The relay access token and when to renew it (ms since 1970), kept while the isolate lives.
    static TOKEN: RefCell<(String, f64)> = const { RefCell::new((String::new(), 0.0)) };
}

struct Config {
    id: String,
    key: String,
    identity: String,
    relay: String,
}

impl Config {
    fn load(env: &Env) -> Option<Self> {
        let var = |name: &str| env.var(name).map(|v| v.to_string()).ok().filter(|v| !v.is_empty());
        if var("PUSH_ENABLED").as_deref() != Some("true") {
            return None;
        }
        Some(Self {
            id: var("PUSH_INSTALLATION_ID")?,
            key: env.secret("PUSH_INSTALLATION_KEY").map(|s| s.to_string()).ok().filter(|v| !v.is_empty())?,
            // The EU region uses the .eu hosts instead.
            identity: var("PUSH_IDENTITY_URI").unwrap_or_else(|| "https://identity.bitwarden.com".into()),
            relay: var("PUSH_RELAY_URI").unwrap_or_else(|| "https://push.bitwarden.com".into()),
        })
    }
}

async fn fetch(url: &str, content_type: &str, bearer: Option<&str>, body: &str) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", content_type)?;
    headers.set("Accept", "application/json")?;
    if let Some(token) = bearer {
        headers.set("Authorization", &format!("Bearer {token}"))?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_headers(headers).with_body(Some(JsValue::from_str(body)));
    let response = Fetch::Request(Request::new_with_init(url, &init)?).send().await?;
    match response.status_code() {
        200..=299 => Ok(response),
        status => Err(Error::internal(format!("Push relay answered {status}"))),
    }
}

async fn token(config: &Config) -> Result<String> {
    let now = worker::Date::now().as_millis() as f64;
    if let Some(token) = TOKEN.with_borrow(|(token, renew)| (now < *renew).then(|| token.clone())) {
        return Ok(token);
    }

    #[derive(Deserialize)]
    struct Token {
        access_token: String,
        expires_in: f64,
    }
    let form = serde_urlencoded::to_string([
        ("grant_type", "client_credentials"),
        ("scope", "api.push"),
        ("client_id", &format!("installation.{}", config.id)),
        ("client_secret", &config.key),
    ])
    .map_err(|e| Error::internal(e.to_string()))?;
    let url = format!("{}/connect/token", config.identity);
    let fresh: Token = fetch(&url, "application/x-www-form-urlencoded", None, &form).await?.json().await?;

    // Renew at half of its lifetime.
    TOKEN.with_borrow_mut(|cache| *cache = (fresh.access_token.clone(), now + fresh.expires_in * 500.0));
    Ok(fresh.access_token)
}

async fn relay(config: &Config, path: &str, body: &Value) -> Result<()> {
    let token = token(config).await?;
    fetch(&format!("{}{path}", config.relay), "application/json", Some(&token), &body.to_string()).await?;
    Ok(())
}

#[derive(Deserialize)]
struct PushDevice {
    uuid: String,
    push_uuid: Option<String>,
}

/// Tell the user's phones about a change. `acting` is the device that made it, which is left out.
/// Failures are only logged: the change itself has already happened.
/// With `always`, send even if no phone is registered any more (a logout deletes the devices first).
pub async fn send(env: &Env, user_uuid: &str, acting: Option<&str>, kind: i32, payload: Value, always: bool) {
    let Some(config) = Config::load(env) else {
        return;
    };
    let Ok(d1) = env.d1("DB") else {
        return;
    };
    let devices: Vec<PushDevice> = db::query_all(
        &d1,
        "SELECT uuid, push_uuid FROM devices WHERE user_uuid = ?1 AND push_token IS NOT NULL",
        &[db::val(user_uuid)],
    )
    .await
    .unwrap_or_default();
    if devices.is_empty() && !always {
        return;
    }
    let data = json!({
        "userId": user_uuid,
        "organizationId": Value::Null,
        "deviceId": devices.iter().find(|d| Some(d.uuid.as_str()) == acting).and_then(|d| d.push_uuid.clone()),
        "identifier": acting,
        "type": kind,
        "payload": payload,
        "clientType": Value::Null,
        "installationId": Value::Null,
    });
    if let Err(e) = relay(&config, "/push/send", &data).await {
        worker::console_warn!("push: {}", e.message);
    }
}

fn database(env: &Env) -> Result<D1Database> {
    env.d1("DB").map_err(|e| Error::internal(e.to_string()))
}

#[derive(Deserialize)]
struct Device {
    atype: i32,
    push_uuid: Option<String>,
    push_token: Option<String>,
}

/// PUT or POST /api/devices/identifier/{id}/token: a mobile app hands over its push token.
pub async fn set_token(mut req: Request, env: &Env) -> Result<Response> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let Some(config) = Config::load(env) else {
        return Ok(Response::ok("")?);
    };
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let push_token = body["pushToken"]
        .as_str()
        .filter(|t| !t.is_empty() && t.len() <= 4096)
        .ok_or_else(|| Error::bad_request("pushToken required"))?;

    let d1 = database(env)?;
    // The device comes from the access token, so nobody can redirect another device's pushes.
    let device: Device = db::query_one(
        &d1,
        "SELECT atype, push_uuid, push_token FROM devices WHERE uuid = ?1 AND user_uuid = ?2",
        &[db::val(&claims.device), db::val(&claims.sub)],
    )
    .await?
    .ok_or_else(|| Error::not_found("Device not found"))?;

    if !matches!(device.atype, ANDROID | IOS) || device.push_token.as_deref() == Some(push_token) {
        return Ok(Response::ok("")?);
    }
    let push_uuid = device.push_uuid.unwrap_or_else(util::get_uuid);
    relay(
        &config,
        "/push/register",
        &json!({
            "deviceId": push_uuid,
            "pushToken": push_token,
            "userId": claims.sub,
            "type": device.atype,
            "identifier": claims.device,
            "installationId": config.id,
        }),
    )
    .await?;
    // Saved only after the relay accepted it, so that a failure is retried next time.
    db::execute(
        &d1,
        "UPDATE devices SET push_uuid = ?1, push_token = ?2 WHERE uuid = ?3 AND user_uuid = ?4",
        &[db::val(&push_uuid), db::val(push_token), db::val(&claims.device), db::val(&claims.sub)],
    )
    .await?;
    Ok(Response::ok("")?)
}

/// PUT or POST /api/devices/identifier/{id}/clear-token. The apps call it without logging in.
pub async fn clear_token(req: Request, env: &Env, device_uuid: &str) -> Result<Response> {
    let Some(config) = Config::load(env) else {
        return Ok(Response::ok("")?);
    };
    let d1 = database(env)?;
    rate_limit::hit(&d1, &format!("cleartoken:{}", rate_limit::client_ip(&req))).await?;
    #[derive(Deserialize)]
    struct Registered {
        push_uuid: String,
    }
    let registered: Vec<Registered> = db::query_all(
        &d1,
        "SELECT push_uuid FROM devices WHERE uuid = ?1 AND push_token IS NOT NULL AND push_uuid IS NOT NULL",
        &[db::val(device_uuid)],
    )
    .await?;
    db::execute(&d1, "UPDATE devices SET push_token = NULL WHERE uuid = ?1", &[db::val(device_uuid)]).await?;
    for device in registered {
        if let Err(e) = relay(&config, "/push/delete", &json!({"id": device.push_uuid})).await {
            worker::console_warn!("push: {}", e.message);
        }
    }
    Ok(Response::ok("")?)
}
