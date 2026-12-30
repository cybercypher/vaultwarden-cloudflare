//! "Log in with device": a new device asks, a logged-in device of the same user approves
//! and hands over the vault key, encrypted for the new device.

use rmpv::Value as MpValue;
use serde::Deserialize;
use serde_json::{json, Value};
use worker::{D1Database, Env, Request, Response};

use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::models::{Device, User};
use crate::notifications::{self, UpdateType};
use crate::push;
use crate::rate_limit;
use crate::util;

/// How long a request can be approved and then used to log in.
const LIFETIME_MINUTES: i64 = 5;

#[derive(Deserialize)]
pub struct AuthRequest {
    pub uuid: String,
    pub user_uuid: String,
    request_device_identifier: String,
    device_type: i32,
    request_ip: String,
    access_code: String,
    public_key: String,
    enc_key: Option<String>,
    master_password_hash: Option<String>,
    approved: Option<i32>,
    creation_date: String,
    response_date: Option<String>,
    authentication_date: Option<String>,
}

impl AuthRequest {
    pub async fn find(uuid: &str, d1: &D1Database) -> Result<Option<Self>> {
        db::query_one(d1, "SELECT * FROM auth_requests WHERE uuid = ?1", &[db::val(uuid)]).await
    }

    fn expired(&self) -> bool {
        self.creation_date < cutoff()
    }

    /// Whether this request can stand in for the master password of `user_uuid`.
    pub fn allows_login(&self, user_uuid: &str, access_code: &str, ip: &str) -> bool {
        self.user_uuid == user_uuid
            && self.approved == Some(1)
            && self.authentication_date.is_none()
            && !self.expired()
            && self.request_ip == ip
            && crypto::ct_eq(&self.access_code, access_code)
    }

    /// Returns false if the request has already been used.
    pub async fn mark_used(&self, d1: &D1Database) -> Result<bool> {
        let row: Option<Value> = db::query_one(
            d1,
            "UPDATE auth_requests SET authentication_date = ?1
             WHERE uuid = ?2 AND authentication_date IS NULL RETURNING uuid",
            &[db::val(&util::now_utc()), db::val(&self.uuid)],
        )
        .await?;
        Ok(row.is_some())
    }

    fn to_json(&self, env: &Env) -> Value {
        json!({
            "id": self.uuid,
            "publicKey": self.public_key,
            "requestDeviceIdentifier": self.request_device_identifier,
            "requestDeviceTypeValue": self.device_type,
            "requestDeviceType": Device::type_to_string(self.device_type),
            "requestIpAddress": self.request_ip,
            "key": self.enc_key,
            "masterPasswordHash": self.master_password_hash,
            "creationDate": util::format_date(&self.creation_date),
            "responseDate": self.response_date.as_deref().map(util::format_date),
            "requestApproved": self.approved == Some(1),
            "origin": get_domain(env),
            "object": "auth-request",
        })
    }
}

/// Requests created before this moment have expired.
fn cutoff() -> String {
    (chrono::Utc::now() - chrono::Duration::minutes(LIFETIME_MINUTES)).format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
}

fn get_domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default()
}

fn device_type(req: &Request) -> Option<i32> {
    req.headers().get("Device-Type").ok().flatten().and_then(|v| v.parse().ok())
}

fn database(env: &Env) -> Result<D1Database> {
    env.d1("DB").map_err(|e| Error::internal(e.to_string()))
}

fn payload(request: &AuthRequest) -> Vec<(MpValue, MpValue)> {
    vec![
        ("Id".into(), MpValue::String(request.uuid.clone().into())),
        ("UserId".into(), MpValue::String(request.user_uuid.clone().into())),
    ]
}

/// The hub of the waiting device, which is not logged in and only knows the request id.
pub fn hub_name(request_id: &str) -> String {
    format!("auth-request:{request_id}")
}

/// POST /api/auth-requests (no login: this is the device asking to be let in)
pub async fn create(mut req: Request, env: &Env) -> Result<Response> {
    let d1 = database(env)?;
    let ip = rate_limit::client_ip(&req);
    rate_limit::hit(&d1, &format!("authreq:{ip}")).await?;

    let device_type = device_type(&req);
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let text = |name: &str| {
        body[name]
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 2048)
            .ok_or_else(|| Error::bad_request(format!("{name} required")))
    };
    let (email, public_key) = (text("email")?, text("publicKey")?);
    let (identifier, access_code) = (text("deviceIdentifier")?, text("accessCode")?);

    // One message for every failure, so this does not reveal which accounts exist.
    let unknown = || Error::bad_request("AuthRequest doesn't exist");
    let user = User::find_by_email(email, &d1).await?.filter(|u| u.enabled != 0).ok_or_else(unknown)?;
    // Only a device that has logged in before may ask.
    let device = Device::find_by_uuid_and_user(identifier, &user.uuid, &d1)
        .await?
        .filter(|d| Some(d.atype) == device_type)
        .ok_or_else(unknown)?;

    let id = util::get_uuid();
    db::execute(
        &d1,
        "INSERT INTO auth_requests
             (uuid, user_uuid, request_device_identifier, device_type, request_ip, access_code, public_key, creation_date)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            db::val(&id),
            db::val(&user.uuid),
            db::val(identifier),
            db::val_i32(device.atype),
            db::val(&ip),
            db::val(access_code),
            db::val(public_key),
            db::val(&util::now_utc()),
        ],
    )
    .await?;
    let request = AuthRequest::find(&id, &d1).await?.ok_or_else(unknown)?;

    let message = notifications::create_update(UpdateType::AuthRequest, payload(&request), Some(identifier));
    let _ = notifications::send_notification(env, &user.uuid, &message).await;
    let data = json!({"userId": user.uuid, "id": request.uuid});
    push::send(env, &user.uuid, Some(identifier), UpdateType::AuthRequest as i32, data, false).await;
    Ok(Response::from_json(&request.to_json(env))?)
}

/// GET /api/auth-requests/{id}/response?code=… (no login: the waiting device)
pub async fn response(req: Request, env: &Env, id: &str) -> Result<Response> {
    let d1 = database(env)?;
    let ip = rate_limit::client_ip(&req);
    let limit_key = format!("authresp:{ip}");
    rate_limit::hit(&d1, &limit_key).await?;

    let code = req.url()?.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.to_string()).unwrap_or_default();
    let request = AuthRequest::find(id, &d1)
        .await?
        .filter(|r| {
            Some(r.device_type) == device_type(&req)
                && r.request_ip == ip
                && !r.expired()
                && crypto::ct_eq(&r.access_code, &code)
        })
        .ok_or_else(|| Error::bad_request("AuthRequest doesn't exist"))?;
    // Waiting devices poll, so only failed lookups count against the limit.
    rate_limit::refund(&d1, &limit_key).await;
    Ok(Response::from_json(&request.to_json(env))?)
}

async fn own_request(req: &Request, env: &Env, id: &str, d1: &D1Database) -> Result<AuthRequest> {
    let claims = auth::get_auth_user(req, &get_domain(env), env)?;
    AuthRequest::find(id, d1)
        .await?
        .filter(|r| r.user_uuid == claims.sub)
        .ok_or_else(|| Error::not_found("AuthRequest doesn't exist"))
}

/// GET /api/auth-requests/{id}
pub async fn get(req: Request, env: &Env, id: &str) -> Result<Response> {
    let d1 = database(env)?;
    let request = own_request(&req, env, id, &d1).await?;
    Ok(Response::from_json(&request.to_json(env))?)
}

/// GET /api/auth-requests and /api/auth-requests/pending
pub async fn pending(req: Request, env: &Env) -> Result<Response> {
    let claims = auth::get_auth_user(&req, &get_domain(env), env)?;
    let d1 = database(env)?;
    let requests: Vec<AuthRequest> = db::query_all(
        &d1,
        "SELECT * FROM auth_requests WHERE user_uuid = ?1 AND approved IS NULL AND creation_date >= ?2
         ORDER BY creation_date DESC",
        &[db::val(&claims.sub), db::val(&cutoff())],
    )
    .await?;
    let data: Vec<Value> = requests.iter().map(|r| r.to_json(env)).collect();
    Ok(Response::from_json(&json!({"data": data, "object": "list", "continuationToken": Value::Null}))?)
}

/// PUT /api/auth-requests/{id}: approve or deny from a logged-in device.
pub async fn respond(mut req: Request, env: &Env, id: &str) -> Result<Response> {
    let d1 = database(env)?;
    let claims = auth::get_auth_user(&req, &get_domain(env), env)?;
    let mut request = own_request(&req, env, id, &d1).await?;
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;

    if body["deviceIdentifier"].as_str() != Some(claims.device.as_str()) {
        return Err(Error::bad_request("Device verification failed"));
    }
    if request.approved.is_some() || request.expired() {
        return Err(Error::bad_request("This request was already answered or has expired"));
    }

    request.response_date = Some(util::now_utc());
    if body["requestApproved"].as_bool() != Some(true) {
        db::execute(&d1, "DELETE FROM auth_requests WHERE uuid = ?1", &[db::val(id)]).await?;
        return Ok(Response::from_json(&request.to_json(env))?);
    }

    request.approved = Some(1);
    request.enc_key = Some(body["key"].as_str().ok_or_else(|| Error::bad_request("key required"))?.to_string());
    request.master_password_hash = body["masterPasswordHash"].as_str().map(str::to_string);
    let updated: Option<Value> = db::query_one(
        &d1,
        "UPDATE auth_requests SET approved = 1, enc_key = ?1, master_password_hash = ?2,
             response_device_id = ?3, response_date = ?4
         WHERE uuid = ?5 AND approved IS NULL RETURNING uuid",
        &[
            db::val_opt(&request.enc_key),
            db::val_opt(&request.master_password_hash),
            db::val(&claims.device),
            db::val_opt(&request.response_date),
            db::val(id),
        ],
    )
    .await?;
    if updated.is_none() {
        return Err(Error::bad_request("This request was already answered"));
    }

    let waiting = notifications::create_anonymous_response(&request.uuid, &request.user_uuid);
    let _ = notifications::send_notification(env, &hub_name(&request.uuid), &waiting).await;
    let update = notifications::create_update(UpdateType::AuthRequestResponse, payload(&request), Some(&claims.device));
    let _ = notifications::send_notification(env, &request.user_uuid, &update).await;
    let data = json!({"userId": request.user_uuid, "id": request.uuid});
    let kind = UpdateType::AuthRequestResponse as i32;
    push::send(env, &request.user_uuid, Some(&claims.device), kind, data, false).await;
    Ok(Response::from_json(&request.to_json(env))?)
}

/// GET /api/devices/knowndevice: decides whether clients offer "Log in with device".
pub async fn known_device(req: Request, env: &Env) -> Result<Response> {
    let header = |name: &str| req.headers().get(name).ok().flatten().unwrap_or_default();
    let email = data_encoding::BASE64URL_NOPAD
        .decode(header("X-Request-Email").trim_end_matches('=').as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    let d1 = database(env)?;
    let known = match User::find_by_email(&email, &d1).await? {
        Some(user) => Device::find_by_uuid_and_user(&header("X-Device-Identifier"), &user.uuid, &d1).await?.is_some(),
        None => false,
    };
    Ok(Response::from_json(&known)?)
}
