use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Extensions, HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use beacon_core::ProxyConfig;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

pub(crate) const MAX_MCP_REQUEST_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_MCP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const UPSTREAM_ENV_PREFIX: &str = "BEACON_MCP_UPSTREAM_";

/// Return true if the canonicalized IP address is loopback, private RFC1918,
/// IPv4 link-local, IPv6 ULA (fc00::/7), or IPv6 link-local (fe80::/10).
pub(crate) fn is_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Return true if `ip` is a standard LAN IP or matches one of `extra_cidrs`.
pub(crate) fn is_lan_ip_with_extras(ip: IpAddr, extra_cidrs: &[ipnet::IpNet]) -> bool {
    let canonical = ip.to_canonical();
    is_lan_ip(canonical) || extra_cidrs.iter().any(|net| net.contains(&canonical))
}

/// Return true if headers indicate the request arrived through a public ingress tunnel/edge.
pub(crate) fn has_public_ingress_header(headers: &HeaderMap) -> bool {
    headers.contains_key("cf-ray")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-beacon-public-ingress")
}

/// Resolve the effective client IP using ConnectInfo and trusted proxy rules.
/// Returns None if ConnectInfo is absent (caller fails closed).
pub(crate) fn effective_client_ip(
    headers: &HeaderMap,
    extensions: &Extensions,
    proxy: &ProxyConfig,
) -> Option<IpAddr> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>()?.0.ip();
    if proxy.preserve_forwarded_headers && beacon_core::trusted_peer(peer, &proxy.trusted_proxies) {
        let mut values = headers.get_all("x-forwarded-for").iter();
        let chain = values.next().and_then(|v| v.to_str().ok());
        let chain = if values.next().is_none() { chain } else { None };
        Some(beacon_core::forwarded_client(
            peer,
            chain,
            &proxy.trusted_proxies,
        ))
    } else {
        Some(peer)
    }
}

/// Enforce that a request to a LAN-only site originated from a LAN peer and not public ingress.
pub(crate) fn check_lan_exposure(
    headers: &HeaderMap,
    extensions: &Extensions,
    proxy: &ProxyConfig,
) -> Result<(), Response> {
    if has_public_ingress_header(headers) {
        return Err(forbidden_response("Public ingress denied for LAN site"));
    }
    match effective_client_ip(headers, extensions, proxy) {
        Some(ip) if is_lan_ip_with_extras(ip, &proxy.lan_extra_cidrs) => Ok(()),
        _ => Err(forbidden_response("LAN-only site")),
    }
}

pub(crate) fn forbidden_response(message: &str) -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(message.to_string()))
        .expect("static forbidden response")
}

pub(crate) fn unauthorized_mcp_response(
    host: &str,
    www_authenticate: &str,
    description: &str,
) -> Response {
    let _ = host;
    let body = json!({
        "error": "invalid_token",
        "error_description": description,
    })
    .to_string();
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, www_authenticate)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("unauthorized MCP response")
}

/// Extract a single `Authorization: Bearer <token>` value.
pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

/// Strip client Authorization headers and optionally inject the configured upstream Bearer token.
pub(crate) fn rewrite_upstream_auth(
    headers: &mut HeaderMap,
    upstream_bearer_env: Option<&str>,
) -> Result<(), Response> {
    headers.remove(header::AUTHORIZATION);
    let Some(env_name) = upstream_bearer_env else {
        return Ok(());
    };
    if !env_name.starts_with(UPSTREAM_ENV_PREFIX)
        || env_name.len() <= UPSTREAM_ENV_PREFIX.len()
        || !env_name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from("Invalid upstream bearer env configuration"))
            .expect("503 response"));
    }
    let token = std::env::var(env_name)
        .ok()
        .filter(|v| !v.trim().is_empty());
    let Some(token) = token else {
        return Err(Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from("Upstream MCP credentials unavailable"))
            .expect("503 response"));
    };
    let mut val = HeaderValue::from_str(&format!("Bearer {}", token.trim())).map_err(|_| {
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from("Invalid upstream MCP credential header"))
            .expect("503 response")
    })?;
    val.set_sensitive(true);
    headers.insert(header::AUTHORIZATION, val);
    Ok(())
}

/// Check if a Content-Encoding header is present and non-identity.
pub(crate) fn has_non_identity_encoding(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_ENCODING).iter().any(|v| {
        v.to_str()
            .map(|s| !s.trim().eq_ignore_ascii_case("identity"))
            .unwrap_or(true)
    })
}

#[derive(Debug)]
pub(crate) struct RequestInspection {
    pub(crate) has_tools_list: bool,
    pub(crate) has_tools_call: bool,
    pub(crate) tool_call_id: Value,
    pub(crate) rewritten_body: Option<Vec<u8>>,
}

fn jsonrpc_error_response(status: StatusCode, id: Value, code: i64, message: &str) -> Response {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .expect("jsonrpc error response")
}

/// Build a fast 200 OK JSON-RPC tool error result when a tool response exceeds
/// the configured web context budget, preserving Mcp-Session-Id if present.
pub(crate) fn tool_budget_exceeded_response(
    id: Value,
    cap: usize,
    mcp_session_id: Option<&HeaderValue>,
) -> Response {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [
                {
                    "type": "text",
                    "text": format!(
                        "Tool response exceeded web context budget ({} bytes). Retry with slim=true, search_resources, or a narrower filter.",
                        cap
                    )
                }
            ]
        }
    })
    .to_string();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(sid) = mcp_session_id {
        builder = builder.header("mcp-session-id", sid.clone());
    }
    builder
        .body(Body::from(payload))
        .expect("tool budget exceeded response")
}

/// Inspect (and optionally inject default_tool_args into) a POST /mcp JSON-RPC body.
/// Rejects malformed JSON, non-object/non-array payloads, malformed `tools/call`, and
/// disallowed tool calls fail-closed before proxying upstream.
pub(crate) fn inspect_mcp_post_body(
    body: &[u8],
    allowlist: Option<&[String]>,
    default_tool_args: Option<&BTreeMap<String, Value>>,
) -> Result<RequestInspection, Response> {
    let mut parsed: Value = serde_json::from_slice(body).map_err(|_| {
        jsonrpc_error_response(StatusCode::BAD_REQUEST, Value::Null, -32700, "Parse error")
    })?;

    let mut has_tools_list = false;
    let mut has_tools_call = false;
    let mut tool_call_id = Value::Null;
    let mut modified = false;

    match &mut parsed {
        Value::Object(obj) => {
            inspect_jsonrpc_item(
                obj,
                allowlist,
                default_tool_args,
                &mut has_tools_list,
                &mut has_tools_call,
                &mut tool_call_id,
                &mut modified,
            )?;
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    Value::Null,
                    -32600,
                    "Invalid Request",
                ));
            }
            for item in items {
                let Some(obj) = item.as_object_mut() else {
                    return Err(jsonrpc_error_response(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32600,
                        "Invalid Request",
                    ));
                };
                inspect_jsonrpc_item(
                    obj,
                    allowlist,
                    default_tool_args,
                    &mut has_tools_list,
                    &mut has_tools_call,
                    &mut tool_call_id,
                    &mut modified,
                )?;
            }
        }
        _ => {
            return Err(jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32600,
                "Invalid Request",
            ));
        }
    }

    let rewritten_body = if modified {
        serde_json::to_vec(&parsed).ok()
    } else {
        None
    };

    Ok(RequestInspection {
        has_tools_list,
        has_tools_call,
        tool_call_id,
        rewritten_body,
    })
}

fn inspect_jsonrpc_item(
    obj: &mut serde_json::Map<String, Value>,
    allowlist: Option<&[String]>,
    default_tool_args: Option<&BTreeMap<String, Value>>,
    has_tools_list: &mut bool,
    has_tools_call: &mut bool,
    tool_call_id: &mut Value,
    modified: &mut bool,
) -> Result<(), Response> {
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let method = obj.get("method").and_then(Value::as_str).map(str::to_owned);
    match method.as_deref() {
        Some("tools/list") => {
            *has_tools_list = true;
            Ok(())
        }
        Some("tools/call") => {
            let tool_name = obj
                .get("params")
                .and_then(Value::as_object)
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map(str::to_owned);
            let Some(tool_name) = tool_name else {
                return Err(jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32600,
                    "Invalid Request: tools/call requires string params.name",
                ));
            };
            if let Some(allowlist) = allowlist {
                if !allowlist.iter().any(|allowed| allowed == &tool_name) {
                    return Err(jsonrpc_error_response(
                        StatusCode::OK,
                        id,
                        -32003,
                        "Tool not allowed",
                    ));
                }
            }
            if !*has_tools_call {
                *tool_call_id = id;
            }
            *has_tools_call = true;

            if let Some(defaults_map) = default_tool_args {
                if let Some(Value::Object(tool_defaults)) = defaults_map.get(&tool_name) {
                    if let Some(Value::Object(params)) = obj.get_mut("params") {
                        let needs_obj = matches!(params.get("arguments"), None | Some(Value::Null));
                        if needs_obj {
                            params.insert(
                                "arguments".to_string(),
                                Value::Object(serde_json::Map::new()),
                            );
                        }
                        if let Some(Value::Object(args)) = params.get_mut("arguments") {
                            for (k, v) in tool_defaults {
                                if !args.contains_key(k) {
                                    args.insert(k.clone(), v.clone());
                                    *modified = true;
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn filter_tools_in_obj(obj: &mut serde_json::Map<String, Value>, allowlist: &[String]) {
    if let Some(result) = obj.get_mut("result").and_then(Value::as_object_mut) {
        if let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) {
            tools.retain(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| allowlist.iter().any(|allowed| allowed == name))
            });
        }
    }
}

pub(crate) fn filter_tools_list_value(value: &mut Value, allowlist: &[String]) {
    match value {
        Value::Object(obj) => filter_tools_in_obj(obj, allowlist),
        Value::Array(items) => {
            for item in items {
                if let Some(obj) = item.as_object_mut() {
                    filter_tools_in_obj(obj, allowlist);
                }
            }
        }
        _ => {}
    }
}

/// Filter a JSON `tools/list` response body. Fails closed on parse error.
pub(crate) fn filter_json_tools_list_body(
    body: &[u8],
    allowlist: &[String],
) -> Result<Vec<u8>, ()> {
    let mut parsed: Value = serde_json::from_slice(body).map_err(|_| ())?;
    filter_tools_list_value(&mut parsed, allowlist);
    serde_json::to_vec(&parsed).map_err(|_| ())
}

/// Filter an SSE `text/event-stream` `tools/list` response body.
/// Handles `\r\n`, multi-line `data:` fields (joined with `\n` per SSE spec),
/// and preserves event metadata (`event:`, `id:`, `retry:`, comments).
/// Fails closed if any non-empty SSE `data` payload is not valid JSON.
pub(crate) fn filter_sse_tools_list_body(body: &[u8], allowlist: &[String]) -> Result<Vec<u8>, ()> {
    let text = std::str::from_utf8(body).map_err(|_| ())?;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());

    let mut meta_lines: Vec<&str> = Vec::new();
    let mut data_lines: Vec<&str> = Vec::new();

    let flush_event = |meta_lines: &mut Vec<&str>,
                       data_lines: &mut Vec<&str>,
                       out: &mut String|
     -> Result<(), ()> {
        if meta_lines.is_empty() && data_lines.is_empty() {
            return Ok(());
        }
        for line in meta_lines.drain(..) {
            out.push_str(line);
            out.push('\n');
        }
        if !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            data_lines.clear();
            let trimmed = joined.trim();
            if !trimmed.is_empty() {
                let mut parsed: Value = serde_json::from_str(trimmed).map_err(|_| ())?;
                filter_tools_list_value(&mut parsed, allowlist);
                let serialized = serde_json::to_string(&parsed).map_err(|_| ())?;
                out.push_str("data: ");
                out.push_str(&serialized);
                out.push('\n');
            }
        }
        out.push('\n');
        Ok(())
    };

    for line in normalized.split('\n') {
        if line.is_empty() {
            flush_event(&mut meta_lines, &mut data_lines, &mut out)?;
        } else if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value);
        } else {
            meta_lines.push(line);
        }
    }
    flush_event(&mut meta_lines, &mut data_lines, &mut out)?;

    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_ip_handles_ipv4_ipv6_and_ipv4_mapped_ipv6() {
        assert!(is_lan_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        assert!(is_lan_ip(IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3))));
        assert!(is_lan_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            192, 168, 1, 5
        ))));
        assert!(is_lan_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            172, 16, 0, 1
        ))));
        assert!(is_lan_ip("::1".parse().unwrap()));
        assert!(is_lan_ip("fd12:3456:789a::1".parse().unwrap()));
        assert!(is_lan_ip("fe80::1".parse().unwrap()));
        assert!(is_lan_ip(IpAddr::V6(
            std::net::Ipv4Addr::new(10, 1, 2, 5).to_ipv6_mapped()
        )));

        assert!(!is_lan_ip("203.0.113.1".parse().unwrap()));
        assert!(!is_lan_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_lan_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_lan_ip("::ffff:203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn lan_exposure_fails_closed_on_missing_connect_info_and_public_headers() {
        let proxy = ProxyConfig::default();
        let headers = HeaderMap::new();
        let empty_ext = Extensions::new();
        assert!(check_lan_exposure(&headers, &empty_ext, &proxy).is_err());

        let mut lan_ext = Extensions::new();
        lan_ext.insert(ConnectInfo(SocketAddr::from(([10, 1, 2, 5], 12345))));
        assert!(check_lan_exposure(&headers, &lan_ext, &proxy).is_ok());

        for hdr in ["cf-ray", "cf-connecting-ip", "x-beacon-public-ingress"] {
            let mut h = HeaderMap::new();
            h.insert(hdr, HeaderValue::from_static("1"));
            assert!(check_lan_exposure(&h, &lan_ext, &proxy).is_err(), "{hdr}");
        }
    }

    #[test]
    fn lan_extra_cidrs_is_opt_in_and_preserves_public_header_fail_closed() {
        let headers = HeaderMap::new();
        let mut ts_ext = Extensions::new();
        ts_ext.insert(ConnectInfo(SocketAddr::from(([100, 87, 116, 46], 54321))));

        // Default ProxyConfig (no lan_extra_cidrs) fails closed on 100.64.0.0/10
        let default_proxy: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(default_proxy.lan_extra_cidrs.is_empty());
        assert!(check_lan_exposure(&headers, &ts_ext, &default_proxy).is_err());

        // Opt-in lan_extra_cidrs allows configured overlay CIDR (IPv4 and IPv4-mapped IPv6)
        let ts_proxy: ProxyConfig =
            serde_json::from_str(r#"{"lan_extra_cidrs":["100.64.0.0/10"]}"#).unwrap();
        assert!(check_lan_exposure(&headers, &ts_ext, &ts_proxy).is_ok());

        let mut ts_mapped_ext = Extensions::new();
        ts_mapped_ext.insert(ConnectInfo(SocketAddr::new(
            IpAddr::V6(std::net::Ipv4Addr::new(100, 111, 102, 98).to_ipv6_mapped()),
            54321,
        )));
        assert!(check_lan_exposure(&headers, &ts_mapped_ext, &ts_proxy).is_ok());

        // Public IPs remain denied even with lan_extra_cidrs enabled
        let mut pub_ext = Extensions::new();
        pub_ext.insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 1], 54321))));
        assert!(check_lan_exposure(&headers, &pub_ext, &ts_proxy).is_err());

        // Public ingress headers remain denied even from an allowed overlay peer
        for hdr in ["cf-ray", "cf-connecting-ip", "x-beacon-public-ingress"] {
            let mut h = HeaderMap::new();
            h.insert(hdr, HeaderValue::from_static("1"));
            assert!(check_lan_exposure(&h, &ts_ext, &ts_proxy).is_err(), "{hdr}");
        }
    }

    #[test]
    fn inspect_post_blocks_disallowed_tools_single_and_batch() {
        let allow = vec!["bootstrap".to_string(), "ready".to_string()];

        let ok_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bootstrap","arguments":{}}}"#;
        assert!(inspect_mcp_post_body(ok_req, Some(&allow), None).is_ok());

        let blocked_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dispatch_run","arguments":{}}}"#;
        let resp = inspect_mcp_post_body(blocked_req, Some(&allow), None).unwrap_err();
        assert_eq!(resp.status(), StatusCode::OK);

        let missing_name = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#;
        let resp = inspect_mcp_post_body(missing_name, Some(&allow), None).unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let batch_with_blocked = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bootstrap"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"approve_release"}}
        ]"#;
        assert!(inspect_mcp_post_body(batch_with_blocked, Some(&allow), None).is_err());

        let tools_list = br#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#;
        let insp = inspect_mcp_post_body(tools_list, Some(&allow), None).unwrap();
        assert!(insp.has_tools_list);
    }

    #[test]
    fn filter_json_and_sse_tools_list() {
        let allow = vec!["bootstrap".to_string(), "read_board".to_string()];

        let json_body = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"bootstrap","description":"ok"},{"name":"dispatch_run","description":"no"}]}}"#;
        let filtered = filter_json_tools_list_body(json_body, &allow).unwrap();
        let val: Value = serde_json::from_slice(&filtered).unwrap();
        let tools = val["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "bootstrap");

        // Multi-line SSE data with CRLF
        let sse_body = concat!(
            "event: message\r\n",
            "id: 42\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\r\n",
            "data: \"result\":{\"tools\":[{\"name\":\"bootstrap\"},{\"name\":\"approve_release\"}]}}\r\n",
            "\r\n"
        );
        let filtered_sse =
            String::from_utf8(filter_sse_tools_list_body(sse_body.as_bytes(), &allow).unwrap())
                .unwrap();
        assert!(filtered_sse.contains("event: message\n"));
        assert!(filtered_sse.contains("id: 42\n"));
        assert!(filtered_sse.contains("\"bootstrap\""));
        assert!(!filtered_sse.contains("approve_release"));

        // Invalid JSON in SSE fails closed
        let bad_sse = b"event: message\ndata: {not-json\n\n";
        assert!(filter_sse_tools_list_body(bad_sse, &allow).is_err());
    }

    #[test]
    fn default_tool_args_injects_missing_keys_and_preserves_explicit_keys() {
        let mut defaults = BTreeMap::new();
        defaults.insert("bootstrap".to_string(), json!({"slim": true, "limit": 10}));

        // Empty arguments -> injects both slim and limit
        let req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bootstrap","arguments":{}}}"#;
        let insp = inspect_mcp_post_body(req, None, Some(&defaults)).unwrap();
        assert!(insp.has_tools_call);
        assert_eq!(insp.tool_call_id, json!(1));
        let rewritten: Value = serde_json::from_slice(&insp.rewritten_body.unwrap()).unwrap();
        assert_eq!(rewritten["params"]["arguments"]["slim"], json!(true));
        assert_eq!(rewritten["params"]["arguments"]["limit"], json!(10));

        // Omitted arguments -> creates arguments object and injects defaults
        let omitted =
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bootstrap"}}"#;
        let insp2 = inspect_mcp_post_body(omitted, None, Some(&defaults)).unwrap();
        let rewritten2: Value = serde_json::from_slice(&insp2.rewritten_body.unwrap()).unwrap();
        assert_eq!(rewritten2["params"]["arguments"]["slim"], json!(true));

        // Explicit caller key preserved
        let explicit = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bootstrap","arguments":{"slim":false}}}"#;
        let insp3 = inspect_mcp_post_body(explicit, None, Some(&defaults)).unwrap();
        let rewritten3: Value = serde_json::from_slice(&insp3.rewritten_body.unwrap()).unwrap();
        assert_eq!(rewritten3["params"]["arguments"]["slim"], json!(false));
        assert_eq!(rewritten3["params"]["arguments"]["limit"], json!(10));
    }
}
