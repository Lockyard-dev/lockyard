// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Identity of a cloud server, including its path prefix.

/// Canonical HTTP(S) server address without user information, query or fragment.
pub fn canonical(raw: &str) -> Option<String> {
    parse(raw).map(normalize)
}

fn parse(raw: &str) -> Option<url::Url> {
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return None;
    }
    Some(url)
}

fn normalize(mut url: url::Url) -> String {
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    url.to_string().trim_end_matches('/').to_owned()
}

pub const INVALID_CLOUD_ENDPOINT: &str =
    "cloud URL must be a valid HTTPS server address (HTTP is allowed for localhost)";

/// The endpoint syntax and transport policy used by Cloud clients and credential bindings.
pub fn cloud_endpoint(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let (scheme, _) = raw.split_once("://")?;
    let url = parse(raw)?;
    if !scheme.eq_ignore_ascii_case(url.scheme()) {
        return None;
    }
    match (url.scheme(), url.host_str()?) {
        ("https", _) | ("http", "localhost" | "127.0.0.1") => Some(normalize(url)),
        _ => None,
    }
}

/// A scope key. Keep the old literal identity for addresses outside the server URL format.
pub fn scope_key(raw: &str) -> String {
    canonical(raw).unwrap_or_else(|| raw.trim_end_matches('/').to_owned())
}

pub fn matches(a: &str, b: &str) -> bool {
    a == b || scope_key(a) == scope_key(b)
}
