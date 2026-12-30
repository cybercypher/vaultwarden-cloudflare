#![allow(dead_code)]
//! Email sending module for Cloudflare Workers.
//!
//! Supports two backends:
//! 1. Cloudflare Email Workers `send_email` binding (free, requires Email Routing setup)
//! 2. HTTP API (Resend, SendGrid, Mailgun, etc.) via fetch
//!
//! Configure via wrangler.toml vars:
//!   MAIL_ENABLED = "true"
//!   MAIL_FROM = "vaultwarden@yourdomain.com"
//!   MAIL_FROM_NAME = "Vaultwarden"
//!   MAIL_BACKEND = "cloudflare" | "resend" | "sendgrid" | "smtp_bridge"
//!
//! For HTTP backends, set the API key as a secret:
//!   wrangler secret put MAIL_API_KEY

use base64::Engine;
use serde_json::json;
use wasm_bindgen::prelude::*;
use worker::Env;

use crate::error::{Error, Result};

/// Check if email sending is enabled.
pub fn is_enabled(env: &Env) -> bool {
    env.var("MAIL_ENABLED").map(|v| v.to_string() == "true").unwrap_or(false)
}

/// Enabled and able to deliver: the Cloudflare backend also needs its binding.
pub fn can_send(env: &Env) -> bool {
    let bound =
        || js_sys::Reflect::get(env.as_ref(), &JsValue::from_str("SEND_EMAIL")).is_ok_and(|b| !b.is_undefined());
    is_enabled(env) && (get_backend(env) != "cloudflare" || bound())
}

fn get_from(env: &Env) -> String {
    env.var("MAIL_FROM").map(|v| v.to_string()).unwrap_or_else(|_| "vaultwarden@example.com".to_string())
}

fn get_from_name(env: &Env) -> String {
    env.var("MAIL_FROM_NAME").map(|v| v.to_string()).unwrap_or_else(|_| "Vaultwarden".to_string())
}

fn get_backend(env: &Env) -> String {
    env.var("MAIL_BACKEND").map(|v| v.to_string()).unwrap_or_else(|_| "cloudflare".to_string())
}

fn get_domain(env: &Env) -> String {
    env.var("DOMAIN").map(|v| v.to_string()).unwrap_or_else(|_| "https://vaultwarden.example.com".to_string())
}

/// Send an email. Dispatches to the configured backend.
pub async fn send_email(env: &Env, to: &str, subject: &str, body_html: &str, body_text: &str) -> Result<()> {
    if !is_enabled(env) {
        return Ok(()); // Silently skip if email not configured
    }

    let backend = get_backend(env);
    match backend.as_str() {
        "cloudflare" => send_via_cloudflare(env, to, subject, body_html, body_text).await,
        "resend" => send_via_resend(env, to, subject, body_html, body_text).await,
        "sendgrid" => send_via_sendgrid(env, to, subject, body_html, body_text).await,
        "mailgun" => send_via_mailgun(env, to, subject, body_html, body_text).await,
        other => Err(Error::internal(format!("Unknown mail backend: {other}"))),
    }
}

// =============================================================================
// Cloudflare Email Service backend (send_email binding)
// =============================================================================

/// Send through the `send_email` binding. On the Workers Free plan Cloudflare only delivers
/// to destination addresses verified in the account.
///
/// wrangler.toml:
/// ```toml
/// [[send_email]]
/// name = "SEND_EMAIL"
/// ```
async fn send_via_cloudflare(env: &Env, to: &str, subject: &str, body_html: &str, body_text: &str) -> Result<()> {
    let missing = || Error::internal("SEND_EMAIL binding not configured. Add [[send_email]] to wrangler.toml");
    let binding = js_sys::Reflect::get(env.as_ref(), &JsValue::from_str("SEND_EMAIL")).map_err(|_| missing())?;
    if binding.is_undefined() || binding.is_null() {
        return Err(missing());
    }

    let message = json!({
        "from": {"email": get_from(env), "name": get_from_name(env)},
        "to": to,
        "subject": subject,
        "html": body_html,
        "text": body_text,
    });
    let message = js_sys::JSON::parse(&message.to_string()).map_err(|_| Error::internal("Invalid email message"))?;

    let send: js_sys::Function = js_sys::Reflect::get(&binding, &JsValue::from_str("send"))
        .ok()
        .and_then(|f| f.dyn_into().ok())
        .ok_or_else(missing)?;
    let promise: js_sys::Promise = send
        .call1(&binding, &message)
        .and_then(|p| p.dyn_into())
        .map_err(|e| Error::internal(format!("Email send failed: {e:?}")))?;
    wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|e| Error::internal(format!("Email send failed: {e:?}")))?;
    Ok(())
}

// =============================================================================
// HTTP API backends
// =============================================================================

/// Send email via Resend (https://resend.com) - 100 emails/day free tier
async fn send_via_resend(env: &Env, to: &str, subject: &str, body_html: &str, _body_text: &str) -> Result<()> {
    let api_key = env
        .secret("MAIL_API_KEY")
        .map_err(|_| Error::internal("MAIL_API_KEY secret not set for Resend backend"))?
        .to_string();
    let from = get_from(env);
    let from_name = get_from_name(env);

    let payload = json!({
        "from": format!("{from_name} <{from}>"),
        "to": [to],
        "subject": subject,
        "html": body_html,
    });

    let mut headers = worker::Headers::new();
    headers.set("Authorization", &format!("Bearer {api_key}"))?;
    headers.set("Content-Type", "application/json")?;

    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);
    init.with_headers(headers);
    init.with_body(Some(JsValue::from_str(&payload.to_string())));

    let request = worker::Request::new_with_init("https://api.resend.com/emails", &init)
        .map_err(|e| Error::internal(format!("Failed to create request: {e}")))?;

    let resp =
        worker::Fetch::Request(request).send().await.map_err(|e| Error::internal(format!("Resend API error: {e}")))?;

    if resp.status_code() >= 400 {
        return Err(Error::internal(format!("Resend API returned status {}", resp.status_code())));
    }

    Ok(())
}

/// Send email via SendGrid (https://sendgrid.com) - 100 emails/day free tier
async fn send_via_sendgrid(env: &Env, to: &str, subject: &str, body_html: &str, body_text: &str) -> Result<()> {
    let api_key = env
        .secret("MAIL_API_KEY")
        .map_err(|_| Error::internal("MAIL_API_KEY secret not set for SendGrid backend"))?
        .to_string();
    let from = get_from(env);
    let from_name = get_from_name(env);

    let payload = json!({
        "personalizations": [{
            "to": [{"email": to}]
        }],
        "from": {
            "email": from,
            "name": from_name
        },
        "subject": subject,
        "content": [
            {"type": "text/plain", "value": body_text},
            {"type": "text/html", "value": body_html}
        ]
    });

    let mut headers = worker::Headers::new();
    headers.set("Authorization", &format!("Bearer {api_key}"))?;
    headers.set("Content-Type", "application/json")?;

    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);
    init.with_headers(headers);
    init.with_body(Some(JsValue::from_str(&payload.to_string())));

    let request = worker::Request::new_with_init("https://api.sendgrid.com/v3/mail/send", &init)
        .map_err(|e| Error::internal(format!("Failed to create request: {e}")))?;

    let resp = worker::Fetch::Request(request)
        .send()
        .await
        .map_err(|e| Error::internal(format!("SendGrid API error: {e}")))?;

    if resp.status_code() >= 400 {
        return Err(Error::internal(format!("SendGrid API returned status {}", resp.status_code())));
    }

    Ok(())
}

/// Send email via Mailgun (https://mailgun.com) - 100 emails/day for 3 months free
async fn send_via_mailgun(env: &Env, to: &str, subject: &str, body_html: &str, body_text: &str) -> Result<()> {
    let api_key = env
        .secret("MAIL_API_KEY")
        .map_err(|_| Error::internal("MAIL_API_KEY secret not set for Mailgun backend"))?
        .to_string();
    let domain = env
        .var("MAILGUN_DOMAIN")
        .map(|v| v.to_string())
        .map_err(|_| Error::internal("MAILGUN_DOMAIN variable not set"))?;
    let from = get_from(env);
    let from_name = get_from_name(env);

    let form_body = serde_urlencoded::to_string(&[
        ("from", format!("{from_name} <{from}>")),
        ("to", to.to_string()),
        ("subject", subject.to_string()),
        ("text", body_text.to_string()),
        ("html", body_html.to_string()),
    ])
    .map_err(|e| Error::internal(format!("Form encoding error: {e}")))?;

    let auth = base64::engine::general_purpose::STANDARD.encode(format!("api:{api_key}"));

    let mut headers = worker::Headers::new();
    headers.set("Authorization", &format!("Basic {auth}"))?;
    headers.set("Content-Type", "application/x-www-form-urlencoded")?;

    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post);
    init.with_headers(headers);
    init.with_body(Some(JsValue::from_str(&form_body)));

    let url = format!("https://api.mailgun.net/v3/{domain}/messages");
    let request = worker::Request::new_with_init(&url, &init)
        .map_err(|e| Error::internal(format!("Failed to create request: {e}")))?;

    let resp =
        worker::Fetch::Request(request).send().await.map_err(|e| Error::internal(format!("Mailgun API error: {e}")))?;

    if resp.status_code() >= 400 {
        return Err(Error::internal(format!("Mailgun API returned status {}", resp.status_code())));
    }

    Ok(())
}

// =============================================================================
// Email content builders (matching original vaultwarden email types)
// =============================================================================

/// Send password hint email.
pub async fn send_password_hint(env: &Env, to: &str, hint: Option<&str>) -> Result<()> {
    let domain = get_domain(env);
    let (subject, html, text) = if let Some(hint) = hint {
        (
            "Your Master Password Hint",
            format!(
                "<html><body>\
                 <p>You (or someone) recently requested your master password hint.</p>\
                 <p>Your hint is: <strong>{hint}</strong></p>\
                 <p>If you did not request this, you can safely ignore this email.</p>\
                 <p><em>{domain}</em></p>\
                 </body></html>"
            ),
            format!(
                "You (or someone) recently requested your master password hint.\n\n\
                 Your hint is: {hint}\n\n\
                 If you did not request this, you can safely ignore this email.\n\n\
                 {domain}"
            ),
        )
    } else {
        (
            "Your Master Password Hint",
            format!(
                "<html><body>\
                 <p>You (or someone) recently requested your master password hint.</p>\
                 <p>Unfortunately, your account does not have a password hint.</p>\
                 <p>If you did not request this, you can safely ignore this email.</p>\
                 <p><em>{domain}</em></p>\
                 </body></html>"
            ),
            format!(
                "You (or someone) recently requested your master password hint.\n\n\
                 Unfortunately, your account does not have a password hint.\n\n\
                 If you did not request this, you can safely ignore this email.\n\n\
                 {domain}"
            ),
        )
    };

    send_email(env, to, subject, &html, &text).await
}

/// Send email verification token.
pub async fn send_verify_email(env: &Env, to: &str, token: &str) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Verify Your Email";
    let html = format!(
        "<html><body>\
         <p>Please verify your email address by clicking the link below:</p>\
         <p><a href=\"{domain}/#/verify-email/?userId=&token={token}\">Verify Email Address</a></p>\
         <p>If you did not create an account, you can safely ignore this email.</p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "Please verify your email address.\n\n\
         Verification link: {domain}/#/verify-email/?userId=&token={token}\n\n\
         If you did not create an account, you can safely ignore this email.\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send welcome email after registration.
pub async fn send_welcome(env: &Env, to: &str) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Welcome to Vaultwarden";
    let html = format!(
        "<html><body>\
         <p>Welcome to Vaultwarden!</p>\
         <p>Your account has been created successfully.</p>\
         <p>You can access your vault at: <a href=\"{domain}\">{domain}</a></p>\
         </body></html>"
    );
    let text = format!(
        "Welcome to Vaultwarden!\n\n\
         Your account has been created successfully.\n\n\
         You can access your vault at: {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send 2FA email token.
pub async fn send_2fa_token(env: &Env, to: &str, token: &str) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Vaultwarden Login Verification Code";
    let html = format!(
        "<html><body>\
         <p>Your two-step login verification code is: <strong>{token}</strong></p>\
         <p>If you did not request this code, you can safely ignore this email. \
         Someone may have entered your email address by mistake.</p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "Your two-step login verification code is: {token}\n\n\
         If you did not request this code, you can safely ignore this email.\n\
         Someone may have entered your email address by mistake.\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send incomplete 2FA login notification.
pub async fn send_incomplete_2fa_notification(
    env: &Env,
    to: &str,
    device_name: &str,
    ip_address: &str,
    login_time: &str,
) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Incomplete Login Attempt";
    let html = format!(
        "<html><body>\
         <p>An incomplete login attempt was detected for your account.</p>\
         <p>Device: <strong>{device_name}</strong><br>\
         IP Address: <strong>{ip_address}</strong><br>\
         Time: <strong>{login_time}</strong></p>\
         <p>If this was you, your master password was entered correctly but the \
         second step of two-step login was not completed.</p>\
         <p>If this was not you, your master password may be compromised. \
         You should change it immediately.</p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "An incomplete login attempt was detected for your account.\n\n\
         Device: {device_name}\n\
         IP Address: {ip_address}\n\
         Time: {login_time}\n\n\
         If this was you, your master password was entered correctly but the \
         second step of two-step login was not completed.\n\n\
         If this was not you, your master password may be compromised. \
         You should change it immediately.\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send organization invite email.
pub async fn send_org_invite(
    env: &Env,
    to: &str,
    org_name: &str,
    invited_by: &str,
    token: &str,
    org_id: &str,
    member_id: &str,
) -> Result<()> {
    let domain = get_domain(env);
    let query = serde_urlencoded::to_string([
        ("organizationId", org_id),
        ("organizationUserId", member_id),
        ("email", to),
        ("organizationName", org_name),
        ("token", token),
        ("initOrganization", "false"),
        ("orgUserHasExistingUser", "true"),
    ])
    .map_err(|e| Error::internal(e.to_string()))?;
    let link = format!("{domain}/#/accept-organization/?{query}");
    let subject = &format!("Join {org_name} on Vaultwarden");
    let html = format!(
        "<html><body>\
         <p>{invited_by} has invited you to join the <strong>{org_name}</strong> organization.</p>\
         <p><a href=\"{link}\">Accept Invitation</a></p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "{invited_by} has invited you to join the {org_name} organization.\n\n\
         Accept invitation: {link}\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send account deletion confirmation email.
pub async fn send_delete_account(env: &Env, to: &str, token: &str) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Delete Your Vaultwarden Account";
    let html = format!(
        "<html><body>\
         <p>A request to delete your account was made. To confirm, click the link below:</p>\
         <p><a href=\"{domain}/#/verify-recover-delete/?userId=&token={token}\">Delete Account</a></p>\
         <p>If you did not request this, you can safely ignore this email.</p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "A request to delete your account was made.\n\n\
         To confirm: {domain}/#/verify-recover-delete/?userId=&token={token}\n\n\
         If you did not request this, you can safely ignore this email.\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}

/// Send email change verification.
pub async fn send_change_email(env: &Env, to: &str, token: &str) -> Result<()> {
    let domain = get_domain(env);
    let subject = "Change Your Email Address";
    let html = format!(
        "<html><body>\
         <p>A request to change your email address was made.</p>\
         <p>Your verification code is: <strong>{token}</strong></p>\
         <p>If you did not request this, you can safely ignore this email.</p>\
         <p><em>{domain}</em></p>\
         </body></html>"
    );
    let text = format!(
        "A request to change your email address was made.\n\n\
         Your verification code is: {token}\n\n\
         If you did not request this, you can safely ignore this email.\n\n\
         {domain}"
    );

    send_email(env, to, subject, &html, &text).await
}
