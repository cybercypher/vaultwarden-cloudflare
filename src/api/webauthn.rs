//! WebAuthn (passkey / security key) as a second factor.
//!
//! Attestation is requested as "none" and not checked: the server only needs to know that
//! later logins are signed by the same key that was registered.

use ciborium::value::Value as Cbor;
use data_encoding::BASE64URL_NOPAD;
use rsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use worker::{D1Database, Env, Request, Response};

use crate::auth;
use crate::crypto;
use crate::db;
use crate::error::{Error, Result};
use crate::models::User;
use crate::util;

pub const TYPE: i32 = 7;
/// Rows holding a pending challenge. Types from 1000 up are internal, never a login provider.
const REGISTER_CHALLENGE_TYPE: i32 = 1003;
const LOGIN_CHALLENGE_TYPE: i32 = 1004;

const CHALLENGE_SECONDS: i64 = 300;
const MAX_KEYS: usize = 5;
const ES256: i64 = -7;
const RS256: i64 = -257;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_ATTESTED_DATA: u8 = 0x40;

#[derive(Serialize, Deserialize)]
struct Registration {
    id: i32,
    name: String,
    credential_id: String,
    alg: i64,
    /// ES256: SEC1 point. RS256: modulus.
    key: String,
    /// RS256 only.
    exponent: String,
    counter: u32,
}

#[derive(Serialize, Deserialize)]
struct Challenge {
    challenge: String,
    expires: i64,
}

/// Scheme, host and port of DOMAIN, plus the bare host used as the relying party id.
fn relying_party(env: &Env) -> (String, String) {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let (scheme, rest) = domain.split_once("://").unwrap_or(("https", &domain));
    let authority = rest.split('/').next().unwrap_or_default().to_lowercase();
    let host = authority.split(':').next().unwrap_or_default().to_string();
    (format!("{scheme}://{authority}"), host)
}

/// Clients send base64 in either alphabet, with or without padding.
fn decode(value: &str) -> Result<Vec<u8>> {
    let normal: String = value
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    BASE64URL_NOPAD.decode(normal.as_bytes()).map_err(|_| Error::bad_request("Invalid security key data"))
}

fn field<'a>(value: &'a Value, names: &[&str]) -> Result<&'a str> {
    names
        .iter()
        .find_map(|name| value.get(*name).and_then(Value::as_str))
        .ok_or_else(|| Error::bad_request(format!("{} required", names[0])))
}

async fn load_registrations(user_uuid: &str, d1: &D1Database) -> Result<Vec<Registration>> {
    #[derive(Deserialize)]
    struct Row {
        data: String,
    }
    let row: Option<Row> = db::query_one(
        d1,
        "SELECT data FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
        &[db::val(user_uuid), db::val_i32(TYPE)],
    )
    .await?;
    Ok(match row {
        Some(row) => serde_json::from_str(&row.data)?,
        None => Vec::new(),
    })
}

async fn save_row(user_uuid: &str, atype: i32, enabled: bool, data: &str, d1: &D1Database) -> Result<()> {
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
                    db::val(data),
                ],
            ),
        ],
    )
    .await
}

async fn new_challenge(user_uuid: &str, atype: i32, d1: &D1Database) -> Result<String> {
    let challenge = BASE64URL_NOPAD.encode(&crypto::get_random_bytes::<32>());
    let stored = Challenge {
        challenge: challenge.clone(),
        expires: chrono::Utc::now().timestamp() + CHALLENGE_SECONDS,
    };
    save_row(user_uuid, atype, false, &serde_json::to_string(&stored)?, d1).await?;
    Ok(challenge)
}

/// Read and delete in one statement, so a challenge can be answered only once.
async fn take_challenge(user_uuid: &str, atype: i32, d1: &D1Database) -> Result<String> {
    #[derive(Deserialize)]
    struct Row {
        data: String,
    }
    let row: Option<Row> = db::query_one(
        d1,
        "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2 RETURNING data",
        &[db::val(user_uuid), db::val_i32(atype)],
    )
    .await?;
    let stored: Option<Challenge> = row.and_then(|r| serde_json::from_str(&r.data).ok());
    match stored {
        Some(c) if c.expires >= chrono::Utc::now().timestamp() => Ok(c.challenge),
        _ => Err(Error::bad_request("The security key request expired, please try again")),
    }
}

fn check_client_data(bytes: &[u8], kind: &str, challenge: &str, origin: &str) -> Result<()> {
    let data: Value = serde_json::from_slice(bytes)?;
    let ok = data["type"].as_str() == Some(kind)
        && data["challenge"].as_str().is_some_and(|c| crypto::ct_eq(c.trim_end_matches('='), challenge))
        && data["origin"].as_str().is_some_and(|o| o.eq_ignore_ascii_case(origin));
    if ok {
        Ok(())
    } else {
        Err(Error::bad_request("Security key response does not match this server"))
    }
}

/// Fixed part of the authenticator data: flags and signature counter.
fn check_auth_data(data: &[u8], rp_id: &str) -> Result<(u8, u32)> {
    if data.len() < 37 || data[..32] != Sha256::digest(rp_id.as_bytes())[..] || data[32] & FLAG_USER_PRESENT == 0 {
        return Err(Error::bad_request("Invalid security key data"));
    }
    let counter = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    Ok((data[32], counter))
}

fn cose_int(map: &[(Cbor, Cbor)], label: i64) -> Option<i64> {
    let value = map.iter().find(|(k, _)| k.as_integer() == Some(label.into()))?.1.as_integer()?;
    i64::try_from(value).ok()
}

fn cose_bytes(map: &[(Cbor, Cbor)], label: i64) -> Option<&[u8]> {
    map.iter().find(|(k, _)| k.as_integer() == Some(label.into()))?.1.as_bytes().map(Vec::as_slice)
}

/// Returns (algorithm, key, exponent) from a COSE public key.
fn parse_cose_key(bytes: &[u8]) -> Option<(i64, Vec<u8>, Vec<u8>)> {
    let value: Cbor = ciborium::from_reader(bytes).ok()?;
    let map = value.as_map()?;
    match cose_int(map, 3)? {
        ES256 => {
            let (x, y) = (cose_bytes(map, -2)?, cose_bytes(map, -3)?);
            let point = [&[0x04], x, y].concat();
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()?;
            Some((ES256, point, Vec::new()))
        }
        RS256 => Some((RS256, cose_bytes(map, -1)?.to_vec(), cose_bytes(map, -2)?.to_vec())),
        _ => None,
    }
}

fn verify_signature(registration: &Registration, message: &[u8], signature: &[u8]) -> Result<bool> {
    let key = decode(&registration.key)?;
    Ok(match registration.alg {
        ES256 => {
            let (Ok(key), Ok(signature)) =
                (p256::ecdsa::VerifyingKey::from_sec1_bytes(&key), p256::ecdsa::Signature::from_der(signature))
            else {
                return Ok(false);
            };
            key.verify(message, &signature).is_ok()
        }
        RS256 => {
            let exponent = decode(&registration.exponent)?;
            let public =
                rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(&key), rsa::BigUint::from_bytes_be(&exponent));
            let (Ok(public), Ok(signature)) = (public, rsa::pkcs1v15::Signature::try_from(signature)) else {
                return Ok(false);
            };
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public).verify(message, &signature).is_ok()
        }
        _ => false,
    })
}

// ============================================================================
// Login
// ============================================================================

/// Options for `navigator.credentials.get`, sent with the "2FA required" answer.
pub async fn login_options(user_uuid: &str, d1: &D1Database, env: &Env) -> Result<Value> {
    let credentials: Vec<Value> = load_registrations(user_uuid, d1)
        .await?
        .iter()
        .map(|r| json!({"type": "public-key", "id": r.credential_id}))
        .collect();
    let challenge = new_challenge(user_uuid, LOGIN_CHALLENGE_TYPE, d1).await?;
    Ok(json!({
        "challenge": challenge,
        "rpId": relying_party(env).1,
        "allowCredentials": credentials,
        "userVerification": "discouraged",
        "timeout": 60000,
    }))
}

/// `token` is the signed assertion as JSON, as the clients' connector page produces it.
pub async fn verify_login(user_uuid: &str, token: &str, d1: &D1Database, env: &Env) -> Result<()> {
    let challenge = take_challenge(user_uuid, LOGIN_CHALLENGE_TYPE, d1).await?;
    let assertion: Value = serde_json::from_str(token)?;
    let response = &assertion["response"];
    let client_data = decode(field(response, &["clientDataJson", "clientDataJSON"])?)?;
    let auth_data = decode(field(response, &["authenticatorData"])?)?;
    let signature = decode(field(response, &["signature"])?)?;
    let credential_id = decode(field(&assertion, &["rawId", "id"])?)?;

    let (origin, rp_id) = relying_party(env);
    check_client_data(&client_data, "webauthn.get", &challenge, &origin)?;
    let (_, counter) = check_auth_data(&auth_data, &rp_id)?;

    let mut registrations = load_registrations(user_uuid, d1).await?;
    let registration = registrations
        .iter_mut()
        .find(|r| decode(&r.credential_id).is_ok_and(|id| id == credential_id))
        .ok_or_else(|| Error::bad_request("Unknown security key"))?;

    let message = [&auth_data[..], &Sha256::digest(&client_data)[..]].concat();
    if !verify_signature(registration, &message, &signature)? {
        return Err(Error::bad_request("Invalid security key signature"));
    }
    // A counter that does not move forward points to a copied key. Keys without one send 0.
    if (counter != 0 || registration.counter != 0) && counter <= registration.counter {
        return Err(Error::bad_request("Security key counter did not increase"));
    }
    if counter != registration.counter {
        registration.counter = counter;
        db::execute(
            d1,
            "UPDATE twofactor SET data = ?1 WHERE user_uuid = ?2 AND atype = ?3",
            &[db::val(&serde_json::to_string(&registrations)?), db::val(user_uuid), db::val_i32(TYPE)],
        )
        .await?;
    }
    Ok(())
}

// ============================================================================
// Settings endpoints
// ============================================================================

/// Authenticate the request and check the master password sent with it.
async fn verified_user(req: &mut Request, env: &Env) -> Result<(User, Value, D1Database)> {
    let domain = env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_default();
    let claims = auth::get_auth_user(req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;
    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let user = User::find_by_uuid(&claims.sub, &d1).await?.ok_or_else(|| Error::not_found("User not found"))?;
    let hash = field(&body, &["masterPasswordHash"])?;
    if !user.check_valid_password(hash) {
        return Err(Error::bad_request("Invalid password"));
    }
    Ok((user, body, d1))
}

/// Newer clients read a `webAuthn` object, older ones the same fields at the top level.
fn keys_response(registrations: &[Registration]) -> Result<Response> {
    let keys: Vec<Value> =
        registrations.iter().map(|r| json!({"id": r.id, "name": r.name, "migrated": false})).collect();
    let state = json!({"enabled": !keys.is_empty(), "keys": keys});
    let mut response = state.clone();
    response["webAuthn"] = state;
    response["object"] = json!("twoFactorWebAuthn");
    Ok(Response::from_json(&response)?)
}

/// POST /api/two-factor/get-webauthn
pub async fn get(mut req: Request, env: &Env) -> Result<Response> {
    let (user, _, d1) = verified_user(&mut req, env).await?;
    keys_response(&load_registrations(&user.uuid, &d1).await?)
}

/// POST /api/two-factor/get-webauthn-challenge
pub async fn challenge(mut req: Request, env: &Env) -> Result<Response> {
    let (user, _, d1) = verified_user(&mut req, env).await?;
    let exclude: Vec<Value> = load_registrations(&user.uuid, &d1)
        .await?
        .iter()
        .map(|r| json!({"type": "public-key", "id": r.credential_id}))
        .collect();
    let challenge = new_challenge(&user.uuid, REGISTER_CHALLENGE_TYPE, &d1).await?;
    let options = json!({
        "rp": {"name": "Vaultwarden", "id": relying_party(env).1},
        "user": {
            "id": BASE64URL_NOPAD.encode(user.uuid.as_bytes()),
            "name": user.email,
            "displayName": user.name,
        },
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": ES256},
            {"type": "public-key", "alg": RS256},
        ],
        "timeout": 60000,
        "attestation": "none",
        "excludeCredentials": exclude,
        "authenticatorSelection": {"requireResidentKey": false, "userVerification": "discouraged"},
        "extensions": {},
        "status": "ok",
        "errorMessage": "",
    });
    let mut response = options.clone();
    response["options"] = options;
    Ok(Response::from_json(&response)?)
}

/// PUT /api/two-factor/webauthn
pub async fn register(mut req: Request, env: &Env) -> Result<Response> {
    let (user, body, d1) = verified_user(&mut req, env).await?;
    let id = body["id"]
        .as_i64()
        .or_else(|| body["id"].as_str().and_then(|s| s.parse().ok()))
        .and_then(|id| i32::try_from(id).ok())
        .ok_or_else(|| Error::bad_request("id required"))?;
    let name = body["name"].as_str().unwrap_or_default().to_string();

    let challenge = take_challenge(&user.uuid, REGISTER_CHALLENGE_TYPE, &d1).await?;
    let response = &body["deviceResponse"]["response"];
    let client_data = decode(field(response, &["clientDataJson", "clientDataJSON"])?)?;
    let attestation = decode(field(response, &["attestationObject", "AttestationObject"])?)?;

    let (origin, rp_id) = relying_party(env);
    check_client_data(&client_data, "webauthn.create", &challenge, &origin)?;

    let invalid = || Error::bad_request("Unsupported security key response");
    let attestation: Cbor = ciborium::from_reader(attestation.as_slice()).map_err(|_| invalid())?;
    let auth_data = attestation
        .as_map()
        .and_then(|map| map.iter().find(|(k, _)| k.as_text() == Some("authData")))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or_else(invalid)?;
    let (flags, counter) = check_auth_data(auth_data, &rp_id)?;
    if flags & FLAG_ATTESTED_DATA == 0 {
        return Err(invalid());
    }
    // After the fixed part: 16 bytes AAGUID, 2 bytes id length, the id, then the public key.
    let id_length = auth_data.get(53..55).map(|b| usize::from(u16::from_be_bytes([b[0], b[1]]))).ok_or_else(invalid)?;
    let credential_id = auth_data.get(55..55 + id_length).ok_or_else(invalid)?;
    let (alg, key, exponent) = auth_data.get(55 + id_length..).and_then(parse_cose_key).ok_or_else(invalid)?;

    let mut registrations = load_registrations(&user.uuid, &d1).await?;
    registrations.retain(|r| r.id != id);
    if registrations.len() >= MAX_KEYS {
        return Err(Error::bad_request("Too many security keys"));
    }
    registrations.push(Registration {
        id,
        name,
        credential_id: BASE64URL_NOPAD.encode(credential_id),
        alg,
        key: BASE64URL_NOPAD.encode(&key),
        exponent: BASE64URL_NOPAD.encode(&exponent),
        counter,
    });
    registrations.sort_by_key(|r| r.id);

    save_row(&user.uuid, TYPE, true, &serde_json::to_string(&registrations)?, &d1).await?;
    super::twofactor::ensure_recovery_code(&user.uuid, &d1).await?;
    keys_response(&registrations)
}

/// DELETE /api/two-factor/webauthn
pub async fn delete(mut req: Request, env: &Env) -> Result<Response> {
    let (user, body, d1) = verified_user(&mut req, env).await?;
    let id = body["id"].as_i64().ok_or_else(|| Error::bad_request("id required"))?;
    let mut registrations = load_registrations(&user.uuid, &d1).await?;
    registrations.retain(|r| i64::from(r.id) != id);
    if registrations.is_empty() {
        db::execute(
            &d1,
            "DELETE FROM twofactor WHERE user_uuid = ?1 AND atype = ?2",
            &[db::val(&user.uuid), db::val_i32(TYPE)],
        )
        .await?;
        crate::api::policies::enforce_two_factor(&user.uuid, &d1).await?;
    } else {
        save_row(&user.uuid, TYPE, true, &serde_json::to_string(&registrations)?, &d1).await?;
    }
    keys_response(&registrations)
}
