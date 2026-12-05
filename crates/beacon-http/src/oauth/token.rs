use super::{
    canonicalize_resource_url, json_no_store, now_seconds, oauth_error, random_token_b64url,
    sha256_bytes, AccessTokenClaims, OAuthProvider, PersistedRefreshToken, RefreshTokenRecord,
    MAX_BODY_BYTES, MAX_REFRESH_TOKENS,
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
            "authorization_code" => self.exchange_auth_code(host, &client_id, &form).await,
            "refresh_token" => self.exchange_refresh_token(host, &client_id, &form).await,
            _ => oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only authorization_code and refresh_token grants are supported",
            ),
        }
    }

    async fn exchange_auth_code(
        &self,
        host: &str,
        client_id: &str,
        form: &TokenRequest,
    ) -> Response {
        let Some(code) = form.code.as_deref().filter(|s| !s.is_empty()) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "code is required",
            );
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

        let mut replay_family = None;
        let outcome = {
            let mut state = self.state.write().unwrap();
            state.prune(now);

            match state.auth_codes.get_mut(&code_hash) {
                None => Err(("invalid_grant", "authorization code is invalid or expired")),
                Some(record) if record.used => {
                    let family = record.family_id;
                    state.revoke_family(family, now, self.access_token_ttl_seconds);
                    replay_family = Some(family);
                    Err(("invalid_grant", "authorization code has already been used"))
                }
                Some(record) if record.exp <= now => {
                    state.auth_codes.remove(&code_hash);
                    Err(("invalid_grant", "authorization code has expired"))
                }
                Some(record)
                    if record.client_id != client_id || record.redirect_uri != redirect_uri =>
                {
                    Err((
                        "invalid_grant",
                        "authorization code does not match client or redirect_uri",
                    ))
                }
                Some(record) => {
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
                    if !self.ct_eq(
                        expected_challenge.as_bytes(),
                        record.code_challenge.as_bytes(),
                    ) {
                        Err(("invalid_grant", "PKCE code_verifier verification failed"))
                    } else {
                        record.used = true;
                        Ok((
                            record.subject.clone(),
                            record.scope.clone(),
                            record.resource.clone(),
                            record.family_id,
                        ))
                    }
                }
            }
        };

        if let Some(family) = replay_family {
            if let Some(ref store) = self.persistence {
                if let Err(err) = store
                    .revoke_refresh_family(family, (now + self.access_token_ttl_seconds) as i64)
                    .await
                {
                    tracing::warn!("failed to persist oauth family revocation: {err}");
                }
            }
        }
        let (subject, scope, resource, family_id) = match outcome {
            Ok(v) => v,
            Err((err, desc)) => return oauth_error(StatusCode::BAD_REQUEST, err, desc),
        };

        self.issue_token_pair(
            host, client_id, &subject, &resource, &scope, family_id, now, None,
        )
        .await
    }

    async fn exchange_refresh_token(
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

        let mut replay_family = None;
        let outcome = {
            let mut state = self.state.write().unwrap();
            state.prune(now);

            match state.refresh_tokens.get_mut(&rt_hash) {
                None => Err(("invalid_grant", "refresh token is invalid or expired")),
                Some(record) if record.used => {
                    let family = record.family_id;
                    state.revoke_family(family, now, self.access_token_ttl_seconds);
                    replay_family = Some(family);
                    Err((
                        "invalid_grant",
                        "refresh token reuse detected; token family revoked",
                    ))
                }
                Some(record) if record.exp <= now => {
                    state.refresh_tokens.remove(&rt_hash);
                    Err(("invalid_grant", "refresh token has expired"))
                }
                Some(record) if record.client_id != client_id => {
                    Err(("invalid_grant", "refresh token does not belong to client"))
                }
                Some(record) => {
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

                    let effective_scope = match form
                        .scope
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(req_scope) => {
                            let granted: Vec<&str> = record.scope.split_whitespace().collect();
                            let requested: Vec<&str> = req_scope.split_whitespace().collect();
                            if requested.is_empty()
                                || !requested.iter().all(|s| granted.contains(s))
                            {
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
                    record.exp = record
                        .exp
                        .max(now.saturating_add(self.access_token_ttl_seconds));
                    Ok((
                        record.subject.clone(),
                        effective_scope,
                        record.resource.clone(),
                        record.family_id,
                    ))
                }
            }
        };

        if let Some(family) = replay_family {
            if let Some(ref store) = self.persistence {
                if let Err(err) = store
                    .revoke_refresh_family(family, (now + self.access_token_ttl_seconds) as i64)
                    .await
                {
                    tracing::warn!("failed to persist oauth family revocation: {err}");
                }
            }
        }
        let (subject, scope, resource, family_id) = match outcome {
            Ok(v) => v,
            Err((err, desc)) => return oauth_error(StatusCode::BAD_REQUEST, err, desc),
        };

        self.issue_token_pair(
            host,
            client_id,
            &subject,
            &resource,
            &scope,
            family_id,
            now,
            Some(rt_hash),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_token_pair(
        &self,
        host: &str,
        client_id: &str,
        subject: &str,
        resource: &str,
        scope: &str,
        family_id: Uuid,
        now: u64,
        replace_old_hash: Option<[u8; 32]>,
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
            fam: family_id,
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

        if let Some(ref store) = self.persistence {
            let persisted = PersistedRefreshToken {
                token_hash: rt_hash,
                family_id,
                subject: subject.to_string(),
                client_id: client_id.to_string(),
                resource: resource.to_string(),
                scope: scope.to_string(),
                exp: refresh_exp as i64,
                revoked: false,
                created_at: now as i64,
            };
            if let Some(old_hash) = replace_old_hash {
                match store
                    .rotate_refresh_token(
                        old_hash,
                        persisted,
                        now as i64,
                        (now + self.access_token_ttl_seconds) as i64,
                    )
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        {
                            let mut state = self.state.write().unwrap();
                            state.revoke_family(family_id, now, self.access_token_ttl_seconds);
                        }
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh token reuse detected; token family revoked",
                        );
                    }
                    Err(err) => {
                        tracing::error!("failed to rotate persisted oauth refresh token: {err}");
                        return oauth_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            "could not rotate refresh token",
                        );
                    }
                }
            } else if let Err(err) = store.upsert_refresh_token(persisted).await {
                tracing::error!("failed to persist oauth refresh token: {err}");
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "could not persist refresh token",
                );
            }
        }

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
                    created_at: now,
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
