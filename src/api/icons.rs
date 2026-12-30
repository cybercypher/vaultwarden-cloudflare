//! GET /icons/:domain/icon.png - website icons for vault items.
//!
//! The Worker fetches the icon itself, so the icon service sees Cloudflare and not the
//! user's address. It does learn which domains are looked up; `ICON_SERVICE = "none"`
//! turns icons off.

use worker::{Env, Fetch, Response, Url};

use crate::error::{Error, Result};

/// A public host name: no scheme, port, path, or bare IP address.
fn is_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && label.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        })
        && domain.rsplit('.').next().is_some_and(|tld| tld.chars().any(|c| c.is_alphabetic()))
}

pub async fn icon(env: &Env, domain: &str) -> Result<Response> {
    let off = env.var("ICON_SERVICE").is_ok_and(|v| v.to_string() == "none");
    let domain = domain.to_lowercase();
    if off || !is_domain(&domain) {
        return Err(Error::not_found("No icon"));
    }

    let url = Url::parse(&format!("https://icons.duckduckgo.com/ip3/{domain}.ico"))
        .map_err(|_| Error::not_found("No icon"))?;
    // An unreachable icon service just means there is no icon.
    let mut source = Fetch::Url(url).send().await.map_err(|_| Error::not_found("No icon"))?;
    if source.status_code() != 200 {
        return Err(Error::not_found("No icon"));
    }
    let bytes = source.bytes().await.map_err(|e| Error::internal(e.to_string()))?;

    let mut response = Response::from_bytes(bytes).map_err(|e| Error::internal(e.to_string()))?;
    let headers = response.headers_mut();
    let _ = headers.set("Content-Type", "image/x-icon");
    let _ = headers.set("X-Content-Type-Options", "nosniff");
    let _ = headers.set("Cache-Control", "public, max-age=604800");
    Ok(response)
}
