// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Identity of a cloud server, including its path prefix.

/// Canonical HTTP(S) server address without user information, query or fragment.
pub fn canonical(raw: &str) -> Option<String> {
    let mut url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return None;
    }
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Some(url.to_string().trim_end_matches('/').to_owned())
}

/// A scope key. Keep the old literal identity for addresses outside the server URL format.
pub fn scope_key(raw: &str) -> String {
    canonical(raw).unwrap_or_else(|| raw.trim_end_matches('/').to_owned())
}

pub fn matches(a: &str, b: &str) -> bool {
    a == b || scope_key(a) == scope_key(b)
}
