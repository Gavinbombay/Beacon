use super::{
    canonicalize_resource_url, json_no_store, now_seconds, oauth_error, random_token_b64url,
    sha256_bytes, AccessTokenClaims, OAuthProvider, RefreshTokenRecord, MAX_BODY_BYTES,
    MAX_REFRESH_TOKENS,
};
use axum::{
    body::to_bytes,
    extract::Request,
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use percent_encoding::percent_decode_str;
use ring::digest;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

impl OAuthProvider {
    pub(super) async fn handle_token(&self, req: Request, host: &str) -> Response {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return oauth_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid_request",
                "Content-Type must be application/x-www-form-urlencoded",
            );
        }

        let basic_client_id = extract_basic_client_id(req.headers());
        let Ok(body) = to_bytes(req.into_body(), MAX_BODY_BYTES).await else {
            return oauth_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request",
                "token request payload too large",
            );
        };
        let Ok(form) = serde_urlencoded::from_bytes::<TokenRequest>(&body) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "malformed token request body",
            );
        };

        let client_id = match (
            form.client_id.as_deref().filter(|s| !s.is_empty()),
            basic_client_id.as_deref().filter(|s| !s.is_empty()),
        ) {
            (Some(body_id), Some(header_id)) if body_id != header_id => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client",
                    "conflicting client_id in header and body",
                );
            }
            (Some(id), _) | (None, Some(id)) => id.to_string(),
            (None, None) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client",
                    "client_id is required",
                );
            }
        };

        match form.grant_type.as_str() {
            "authorization_code" => self.exchange_auth_code(host, &client_id, &form),
            "refresh_token" => self.exchange_refresh_token(host, &client_id, &form),
            _ => oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only authorization_code and refresh_token grants are supported",
            ),
        }
    }

    fn exchange_auth_code(&self, host: &str, client_id: &str, form: &TokenRequest) -> Response {
        let Some(code) = form.code.as_deref().filter(|s| !s.is_empty()) else {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code is required");
        };
        let Some(redirect_uri) = form.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "redirect_uri is required",
            );
        };
        let Some(code_verifier) = form.code_verifier.as_deref().filter(|s| !s.is_empty()) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "code_verifier is required",
            );
        };
        if !is_valid_code_verifier(code_verifier) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "code_verifier format is invalid",
            );
        }

        let now = now_seconds();
        let code_hash = sha256_bytes(code.as_bytes());
        let expected_challenge =
            URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, code_verifier.as_bytes()));

        let (subject, scope, resource, family_id) = {
            let mut state = self.state.write().unwrap();
            state.prune(now);

            let Some(record) = state.auth_codes.get_mut(&code_hash) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "authorization code is invalid or expired",
                );
            };

            if record.used {
                let family = record.family_id;
                state.revoke_family(family, now);
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "authorization code has already been used",
                );
            }

            if record.exp <= now {
                state.auth_codes.remove(&code_hash);
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "authorization code has expired",
                );
            }

            if record.client_id != client_id || record.redirect_uri != redirect_uri {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "authorization code does not match client or redirect_uri",
                );
            }

            if let Some(ref requested_resource) = form.resource {
                match canonicalize_resource_url(requested_resource) {
                    Some(ref canon) if canon == &record.resource => {}
                    _ => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_target",
                            "requested resource does not match authorization grant",
                        );
                    }
                }
            }

            if !self.ct_eq(expected_challenge.as_bytes(), record.code_challenge.as_bytes())
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE code_verifier verification failed",
                );
            }

            record.used = true;
            (
                record.subject.clone(),
                record.scope.clone(),
                record.resource.clone(),
                record.family_id,
            )
        };

        self.issue_token_pair(host, client_id, &subject, &resource, &scope, family_id, now)
    }

    fn exchange_refresh_token(
        &self,
        host: &str,
        client_id: &str,
        form: &TokenRequest,
    ) -> Response {
        let Some(refresh_token) = form.refresh_token.as_deref().filter(|s| !s.is_empty()) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "refresh_token is required",
            );
        };

        let now = now_seconds();
        let rt_hash = sha256_bytes(refresh_token.as_bytes());

        let (subject, scope, resource, family_id) = {
            let mut state = self.state.write().unwrap();
            state.prune(now);

            let Some(record) = state.refresh_tokens.get_mut(&rt_hash) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token is invalid or expired",
                );
            };

            if record.used {
                let family = record.family_id;
                state.revoke_family(family, now);
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token reuse detected; token family revoked",
                );
            }

            if record.exp <= now {
                state.refresh_tokens.remove(&rt_hash);
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token has expired",
                );
            }

            if record.client_id != client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token does not belong to client",
                );
            }

            if let Some(ref requested_resource) = form.resource {
                match canonicalize_resource_url(requested_resource) {
                    Some(ref canon) if canon == &record.resource => {}
                    _ => {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_target",
                            "requested resource does not match refresh grant",
                        );
                    }
                }
            }

            let effective_scope = match form.scope.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                Some(req_scope) => {
                    let granted: Vec<&str> = record.scope.split_whitespace().collect();
                    let requested: Vec<&str> = req_scope.split_whitespace().collect();
                    if requested.is_empty() || !requested.iter().all(|s| granted.contains(s)) {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_scope",
                            "requested scope exceeds original grant",
                        );
                    }
                    requested.join(" ")
                }
                None => record.scope.clone(),
            };

            record.used = true;
            (
                record.subject.clone(),
                effective_scope,
                record.resource.clone(),
                record.family_id,
            )
        };

        self.issue_token_pair(host, client_id, &subject, &resource, &scope, family_id, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_token_pair(
        &self,
        host: &str,
        client_id: &str,
        subject: &str,
        resource: &str,
        scope: &str,
        family_id: Uuid,
        now: u64,
    ) -> Response {
        let jti = Uuid::new_v4();
        let access_exp = now + self.access_token_ttl_seconds;
        let claims = AccessTokenClaims {
            iss: format!("https://{host}"),
            sub: subject.to_string(),
            aud: resource.to_string(),
            client_id: client_id.to_string(),
            scope: scope.to_string(),
            iat: now,
            exp: access_exp,
            jti,
        };

        let Ok(access_token) = self.sign_access_token(&claims) else {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not sign access token",
            );
        };

        let Ok(refresh_token) = random_token_b64url(32) else {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not generate refresh token",
            );
        };
        let rt_hash = sha256_bytes(refresh_token.as_bytes());
        let refresh_exp = now + self.refresh_token_ttl_seconds;

        {
            let mut state = self.state.write().unwrap();
            state.prune(now);
            if state.refresh_tokens.len() >= MAX_REFRESH_TOKENS {
                return oauth_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "refresh token storage capacity reached",
                );
            }
            state.refresh_tokens.insert(
                rt_hash,
                RefreshTokenRecord {
                    family_id,
                    client_id: client_id.to_string(),
                    subject: subject.to_string(),
                    resource: resource.to_string(),
                    scope: scope.to_string(),
                    exp: refresh_exp,
                    used: false,
                },
            );
            state
                .family_jtis
                .entry(family_id)
                .or_default()
                .push((jti, access_exp));
        }

        json_no_store(
            StatusCode::OK,
            json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": self.access_token_ttl_seconds,
                "refresh_token": refresh_token,
                "scope": scope
            }),
        )
    }
}

fn is_valid_code_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn extract_basic_client_id(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let decoded_str = std::str::from_utf8(&decoded).ok()?;
    let (user, _pass) = decoded_str.split_once(':')?;
    let client_id = percent_decode_str(user).decode_utf8().ok()?.into_owned();
    if client_id.is_empty() {
        None
    } else {
        Some(client_id)
    }
}
