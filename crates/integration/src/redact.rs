//! Removes credentials from received data before any of it is stored. See "Redaction" in
//! `docs/design.md`.
//!
//! - Fields named like a credential (password, token, cookie, authorization, ...) lose their value.
//! - So do fields named as the ID of a login session, which may be its token or the token's hash.
//! - Of request headers, only a list of harmless ones keep theirs.
//! - Query strings keep their parameter names but lose the values, on their own and inside URLs;
//!   URLs also lose user names, passwords and fragments.
//! - JSON held in a string is treated the same way.

use serde_json::{Map, Value};

/// What a removed value is replaced with
pub const REDACTED: &str = "[redacted]";

/// How deep JSON inside of strings inside of JSON is followed; anything deeper is removed
const MAX_NESTING: usize = 8;

/// Redact every value of a JSON object in place
pub fn object(map: &mut Map<String, Value>) {
    redact_object(map, 0);
}

fn redact_object(map: &mut Map<String, Value>, depth: usize) {
    for (key, value) in map.iter_mut() {
        field(key, value, depth);
    }
}

fn field(key: &str, value: &mut Value, depth: usize) {
    let name = normalize(key);
    if is_credential(&name) {
        remove(value);
    } else if name.ends_with("headers") {
        headers(value, depth);
    } else if matches!(name.as_str(), "query" | "querystring" | "queryparams" | "searchparams") {
        query_field(value);
    } else {
        any(value, depth);
    }
}

fn any(value: &mut Value, depth: usize) {
    match value {
        Value::Object(map) => redact_object(map, depth),
        Value::Array(items) => items.iter_mut().for_each(|v| any(v, depth)),
        Value::String(s) => text(s, depth),
        _ => {}
    }
}

/// Lowercase letters and digits only, so `X-Api-Key`, `x_api_key` and `xApiKey` are the same
fn normalize(key: &str) -> String {
    key.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn is_credential(name: &str) -> bool {
    const ENDINGS: [&str; 17] = [
        "accesskey",
        "apikey",
        "authorization",
        "clientsecret",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "jwt",
        "passphrase",
        "passwd",
        "password",
        "pincode",
        "privatekey",
        "secret",
        "secrets",
        "token",
    ];
    // The ID of a login session, whose prefix tells it from other kinds, e.g. a tunnel's
    const SESSION_IDS: [&str; 3] = ["requestsessionid", "resourcesessionid", "usersessionid"];
    matches!(name, "auth" | "otp" | "pin" | "pwd" | "sig" | "signature" | "tokens")
        || ENDINGS.iter().chain(&SESSION_IDS).any(|e| name.ends_with(e))
}

/// Remove a value; null and booleans ("has a password") say nothing secret
fn remove(value: &mut Value) {
    if !matches!(value, Value::Null | Value::Bool(_)) {
        *value = REDACTED.into();
    }
}

/// Headers as an object, or as JSON in a string. Anything else is removed whole.
fn headers(value: &mut Value, depth: usize) {
    match value {
        Value::Null => {}
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if is_harmless_header(&key.to_ascii_lowercase()) { any(value, depth) } else { remove(value) }
            }
        }
        Value::String(s) if s.is_empty() => {}
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(mut inner @ Value::Object(_)) => {
                headers(&mut inner, depth);
                *s = inner.to_string();
            }
            _ => remove(value),
        },
        _ => remove(value),
    }
}

fn is_harmless_header(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "cf-connecting-ip"
            | "cf-ipcountry"
            | "connection"
            | "content-length"
            | "content-type"
            | "dnt"
            | "host"
            | "origin"
            | "range"
            | "referer"
            | "upgrade"
            | "user-agent"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-port"
            | "x-forwarded-proto"
            | "x-real-ip"
            | "x-requested-with"
    ) || name.starts_with("sec-fetch-")
        || name.starts_with("sec-ch-ua")
}

/// A query on its own: `a=1&b=2`, an object, or an object as JSON in a string
fn query_field(value: &mut Value) {
    match value {
        Value::Object(map) => map.values_mut().for_each(remove),
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(mut map)) => {
                map.values_mut().for_each(remove);
                *s = Value::Object(map).to_string();
            }
            _ => *s = query(s),
        },
        _ => remove(value),
    }
}

/// `?a=1&b&c=2` as `?a=[redacted]&b&c=[redacted]`. A parameter without `=` could be a bare token,
/// so a long one is removed.
fn query(s: &str) -> String {
    let (mark, params) = match s.strip_prefix('?') {
        Some(rest) => ("?", rest),
        None => ("", s),
    };
    let params: Vec<String> = params
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((name, "")) => format!("{name}="),
            Some((name, _)) => format!("{name}={REDACTED}"),
            None if p.len() > 16 => REDACTED.into(),
            None => p.into(),
        })
        .collect();
    format!("{mark}{}", params.join("&"))
}

fn text(s: &mut String, depth: usize) {
    let trimmed = s.trim_start();
    if trimmed.starts_with(['{', '[']) && trimmed != REDACTED {
        if depth >= MAX_NESTING {
            *s = REDACTED.into();
            return;
        }
        if let Ok(mut inner) = serde_json::from_str::<Value>(trimmed) {
            let before = inner.clone();
            any(&mut inner, depth + 1);
            if inner != before {
                *s = inner.to_string();
            }
            return;
        }
    }
    let lower = trimmed.get(..7).unwrap_or("").to_ascii_lowercase();
    if lower == "bearer " || lower.starts_with("basic ") {
        *s = REDACTED.into();
        return;
    }
    if s.contains("://") || s.starts_with('/') {
        *s = url(s);
    }
}

/// A URL or path without user name, password, query values and fragment
fn url(s: &str) -> String {
    let (rest, fragment) = match s.split_once('#') {
        Some((rest, f)) if !f.is_empty() => (rest, format!("#{REDACTED}")),
        _ => (s, String::new()),
    };
    let (base, params) = match rest.split_once('?') {
        Some((base, q)) => (base, format!("?{}", query(q))),
        None => (rest, String::new()),
    };
    let base = match base.split_once("://") {
        Some((scheme, after)) => {
            let end = after.find('/').unwrap_or(after.len());
            match after[..end].rfind('@') {
                Some(at) => format!("{scheme}://{REDACTED}{}", &after[at..]),
                None => base.to_owned(),
            }
        }
        None => base.to_owned(),
    };
    format!("{base}{params}{fragment}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn redacted(v: Value) -> Value {
        let Value::Object(mut map) = v else { panic!("object") };
        object(&mut map);
        let once = map.clone();
        object(&mut map);
        assert_eq!(map, once, "redacting twice changes nothing");
        Value::Object(map)
    }

    #[test]
    fn removes_credentials_by_name() {
        assert_eq!(
            redacted(json!({
                "password": "hunter2", "X-Api-Key": "k", "accessToken": 123456, "pincode": 1234, "Set-Cookie": ["a=b"],
                "nested": [{ "client_secret": { "v": "x" } }],
                "hasPassword": true, "token": null, "accessTokenId": 7, "actorType": "apiKey", "type": "pincode"
            })),
            json!({
                "password": REDACTED, "X-Api-Key": REDACTED, "accessToken": REDACTED, "pincode": REDACTED,
                "Set-Cookie": REDACTED,
                "nested": [{ "client_secret": REDACTED }],
                "hasPassword": true, "token": null, "accessTokenId": 7, "actorType": "apiKey", "type": "pincode"
            })
        );
    }

    #[test]
    fn keeps_only_harmless_headers() {
        let headers = json!({
            "Cookie": "session=abc", "X-Custom-Auth": "abc", "User-Agent": "curl/8.0", "Host": "cloud.example.com",
            "Referer": "https://cloud.example.com/a?t=1"
        });
        let want = json!({
            "Cookie": REDACTED, "X-Custom-Auth": REDACTED, "User-Agent": "curl/8.0", "Host": "cloud.example.com",
            "Referer": format!("https://cloud.example.com/a?t={REDACTED}")
        });
        assert_eq!(redacted(json!({ "headers": headers }))["headers"], want);
        let text = redacted(json!({ "headers": headers.to_string() }));
        assert_eq!(serde_json::from_str::<Value>(text["headers"].as_str().unwrap()).unwrap(), want);
        assert_eq!(redacted(json!({ "headers": "Cookie: a=b" }))["headers"], REDACTED);
        assert_eq!(redacted(json!({ "headers": [["cookie", "a=b"]] }))["headers"], REDACTED);
        assert_eq!(redacted(json!({ "headers": null }))["headers"], Value::Null);
    }

    #[test]
    fn removes_login_session_ids() {
        assert_eq!(
            redacted(json!({
                "resourceSessionId": "abc", "user_session_id": "abc", "requestSessionId": null, "sessionId": "s-1",
                "metadata": r#"{"accessTokenId":"t1","resourceSessionId":"abc"}"#
            })),
            json!({
                "resourceSessionId": REDACTED, "user_session_id": REDACTED, "requestSessionId": null, "sessionId": "s-1",
                "metadata": format!(r#"{{"accessTokenId":"t1","resourceSessionId":"{REDACTED}"}}"#)
            })
        );
    }

    #[test]
    fn strips_query_values_and_urls() {
        let r = redacted(json!({
            "query": "a=1&b&token=x&c=",
            "originalRequestURL": "https://alice:pw@cloud.example.com/x?p_session=abc&y=2#frag",
            "path": "/x?code=1",
            "plain": "/index.php",
            "bare": "https://cloud.example.com/?0123456789abcdef0123456789abcdef",
            "userAgent": "bot/1.0 (+https://example.com/bot)"
        }));
        assert_eq!(r["query"], format!("a={REDACTED}&b&token={REDACTED}&c="));
        assert_eq!(
            r["originalRequestURL"],
            format!("https://{REDACTED}@cloud.example.com/x?p_session={REDACTED}&y={REDACTED}#{REDACTED}")
        );
        assert_eq!(r["path"], format!("/x?code={REDACTED}"));
        assert_eq!(r["plain"], "/index.php");
        assert_eq!(r["bare"], format!("https://cloud.example.com/?{REDACTED}"));
        assert_eq!(r["userAgent"], "bot/1.0 (+https://example.com/bot)");
        assert_eq!(redacted(json!({ "query": { "t": "x" } }))["query"]["t"], REDACTED);
        assert_eq!(redacted(json!({ "query": r#"{"t":"x"}"# }))["query"], format!(r#"{{"t":"{REDACTED}"}}"#));
    }

    #[test]
    fn looks_inside_json_text() {
        let r = redacted(json!({ "metadata": r#"{"resourceId":7,"password":"x"}"#, "auth_header": "Bearer abc" }));
        assert_eq!(r["metadata"], format!(r#"{{"password":"{REDACTED}","resourceId":7}}"#));
        assert_eq!(r["auth_header"], REDACTED);
        // Unchanged text keeps its exact form
        assert_eq!(redacted(json!({ "metadata": "{ \"b\": 1,\"a\":2 }" }))["metadata"], "{ \"b\": 1,\"a\":2 }");
        // Nested beyond reason
        let mut deep = r#"{"password":"x"}"#.to_owned();
        for _ in 0..12 {
            deep = json!({ "m": deep }).to_string();
            if deep.len() > 100_000 {
                break;
            }
        }
        assert!(!redacted(json!({ "m": deep })).to_string().contains("\"x"), "hidden by nesting");
    }
}
