use blivast_http::filter_headers;
use http::{HeaderMap, HeaderName, HeaderValue};

fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut m = HeaderMap::new();
    for (k, v) in pairs {
        m.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    m
}

#[test]
fn keeps_allowlisted_drops_rest() {
    let src = hm(&[
        ("authorization", "Bearer x"),
        ("mcp-session-id", "abc"),
        ("content-type", "application/json"),
        ("connection", "keep-alive"),
        ("transfer-encoding", "chunked"),
        ("x-random", "nope"),
    ]);
    let out = filter_headers(&src);
    assert!(out.contains_key("authorization"));
    assert!(out.contains_key("mcp-session-id"));
    assert!(out.contains_key("content-type"));
    assert!(
        !out.contains_key("connection"),
        "hop-by-hop must be dropped"
    );
    assert!(!out.contains_key("transfer-encoding"));
    assert!(
        !out.contains_key("x-random"),
        "non-allowlisted must be dropped"
    );
}

#[test]
fn allowlist_is_case_insensitive() {
    let src = hm(&[("Authorization", "Bearer x"), ("MCP-Session-Id", "abc")]);
    let out = filter_headers(&src);
    assert_eq!(out.len(), 2);
}
