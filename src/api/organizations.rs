use serde_json::{json, Value};
use worker::{Env, Request, Response};

use crate::auth;
use crate::db;
use crate::error::{Error, Result};
use crate::models::organization::{Membership, Organization, MEMBERSHIP_CONFIRMED, MEMBERSHIP_OWNER};
use crate::util;

/// POST /api/organizations
pub async fn create(mut req: Request, env: &Env) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let body: Value = req.json().await.map_err(|e| Error::bad_request(e.to_string()))?;
    let single = crate::api::policies::SINGLE_ORG;
    crate::api::policies::forbid(&claims.sub, single, "An organization policy forbids joining another one", &d1)
        .await?;
    let name = body["name"].as_str().ok_or_else(|| Error::bad_request("name required"))?;
    let billing_email = body["billingEmail"].as_str().unwrap_or(&claims.email);

    let org = Organization::new(name.to_string(), billing_email.to_string());

    // Set org keys if provided
    let mut org = org;
    if let Some(key) = body["key"].as_str() {
        // keys are provided during org creation
        if let Some(keys) = body.get("keys") {
            org.public_key = keys["publicKey"].as_str().map(|s| s.to_string());
            org.private_key = keys["encryptedPrivateKey"].as_str().map(|s| s.to_string());
        }

        org.save(&d1).await?;

        // Create owner membership
        let membership = Membership {
            uuid: util::get_uuid(),
            user_uuid: claims.sub.clone(),
            org_uuid: org.uuid.clone(),
            invited_by_email: None,
            access_all: 1,
            akey: key.to_string(),
            status: MEMBERSHIP_CONFIRMED,
            atype: MEMBERSHIP_OWNER,
            reset_password_key: None,
            external_id: None,
        };
        membership.save(&d1).await?;
    } else {
        org.save(&d1).await?;
    }

    // Default collection, named by the client (already encrypted with the org key).
    if let Some(collection) = body["collectionName"].as_str().filter(|n| !n.is_empty()) {
        db::execute(
            &d1,
            "INSERT INTO collections (uuid, org_uuid, name) VALUES (?1, ?2, ?3)",
            &[db::val(&util::get_uuid()), db::val(&org.uuid), db::val(collection)],
        )
        .await?;
    }

    // Build response
    let membership = Membership {
        uuid: util::get_uuid(),
        user_uuid: claims.sub.clone(),
        org_uuid: org.uuid.clone(),
        invited_by_email: None,
        access_all: 1,
        akey: body["key"].as_str().unwrap_or("").to_string(),
        status: MEMBERSHIP_CONFIRMED,
        atype: MEMBERSHIP_OWNER,
        reset_password_key: None,
        external_id: None,
    };

    Response::from_json(&org.to_json(&membership)).map_err(|e| Error::internal(e.to_string()))
}

/// GET /api/organizations/:org_id
pub async fn get_org(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let org =
        Organization::find_by_uuid(org_id, &d1).await?.ok_or_else(|| Error::not_found("Organization not found"))?;
    let membership = require_membership(&claims.sub, org_id, &d1).await?;

    Response::from_json(&org.to_json(&membership)).map_err(|e| Error::internal(e.to_string()))
}

/// DELETE /api/organizations/:org_id
pub async fn delete_org(mut req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let membership = require_membership(&claims.sub, org_id, &d1).await?;
    if membership.atype != MEMBERSHIP_OWNER {
        return Err(Error::unauthorized("Only owners can delete organizations"));
    }

    // Verify password (mandatory)
    let body: Value = req.json().await.unwrap_or(json!({}));
    let hash =
        body["masterPasswordHash"].as_str().ok_or_else(|| Error::bad_request("masterPasswordHash is required"))?;
    {
        let user = crate::models::User::find_by_uuid(&claims.sub, &d1)
            .await?
            .ok_or_else(|| Error::not_found("User not found"))?;
        if !user.check_valid_password(hash) {
            return Err(Error::bad_request("Invalid password"));
        }
    }

    // Delete all org data
    db::execute(
        &d1,
        "DELETE FROM ciphers_collections WHERE collection_uuid IN (SELECT uuid FROM collections WHERE org_uuid = ?1)",
        &[db::val(org_id)],
    )
    .await?;
    db::execute(
        &d1,
        "DELETE FROM users_collections WHERE collection_uuid IN (SELECT uuid FROM collections WHERE org_uuid = ?1)",
        &[db::val(org_id)],
    )
    .await?;
    db::execute(
        &d1,
        "DELETE FROM collections_groups WHERE collections_uuid IN (SELECT uuid FROM collections WHERE org_uuid = ?1)",
        &[db::val(org_id)],
    )
    .await?;
    db::execute(&d1, "DELETE FROM collections WHERE org_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(
        &d1,
        "DELETE FROM groups_users WHERE groups_uuid IN (SELECT uuid FROM groups WHERE organizations_uuid = ?1)",
        &[db::val(org_id)],
    )
    .await?;
    db::execute(&d1, "DELETE FROM groups WHERE organizations_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM org_policies WHERE org_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM ciphers WHERE organization_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM users_organizations WHERE org_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM organization_api_key WHERE org_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM event WHERE org_uuid = ?1", &[db::val(org_id)]).await?;
    db::execute(&d1, "DELETE FROM organizations WHERE uuid = ?1", &[db::val(org_id)]).await?;

    Response::ok("").map_err(|e| Error::internal(e.to_string()))
}

/// GET /api/organizations/:org_id/keys
pub async fn get_org_keys(req: Request, env: &Env, org_id: &str) -> Result<Response> {
    let domain = get_domain(env);
    let claims = auth::get_auth_user(&req, &domain, env)?;
    let d1 = env.d1("DB").map_err(|e| Error::internal(e.to_string()))?;

    let _membership = require_membership(&claims.sub, org_id, &d1).await?;
    let org =
        Organization::find_by_uuid(org_id, &d1).await?.ok_or_else(|| Error::not_found("Organization not found"))?;

    let response = json!({
        "publicKey": org.public_key,
        "privateKey": org.private_key,
        "object": "organizationKeys",
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

/// GET /api/plans (static response)
pub fn get_plans() -> Result<Response> {
    let response = json!({
        "data": [],
        "object": "list",
        "continuationToken": Value::Null,
    });
    Response::from_json(&response).map_err(|e| Error::internal(e.to_string()))
}

async fn require_membership(user_uuid: &str, org_uuid: &str, d1: &worker::D1Database) -> Result<Membership> {
    let membership: Option<Membership> = db::query_one(
        d1,
        "SELECT * FROM users_organizations WHERE user_uuid = ?1 AND org_uuid = ?2 AND status = ?3",
        &[db::val(user_uuid), db::val(org_uuid), db::val_i32(MEMBERSHIP_CONFIRMED)],
    )
    .await?;

    membership.ok_or_else(|| Error::not_found("Not a member of this organization"))
}

fn get_domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_else(|_| "https://vaultwarden.example.com".to_string())
}
