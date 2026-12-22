use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use jsonwebtoken::{DecodingKey, Validation, decode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

pub const BEARER_SUBPROTOCOL: &str = "bearer";

const TOOL_TOKEN_USE: &str = "tool";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidToken;

impl std::fmt::Display for InvalidToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid or expired token")
    }
}

impl std::error::Error for InvalidToken {}

// rfc 7518 section 3.2 requires an HS256 key of at least 256 bits
const MIN_SECRET_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakSecret {
    Blank {
        variable: &'static str,
    },
    Short {
        variable: &'static str,
        bytes: usize,
    },
}

impl std::fmt::Display for WeakSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WeakSecret::Blank { variable } => {
                write!(formatter, "{variable} is empty or only whitespace")
            }
            WeakSecret::Short { variable, bytes } => write!(
                formatter,
                "{variable} is {bytes} bytes, need at least {MIN_SECRET_BYTES}"
            ),
        }
    }
}

impl std::error::Error for WeakSecret {}

pub fn check_signing_secret(variable: &'static str, secret: &str) -> Result<(), WeakSecret> {
    if secret.trim().is_empty() {
        return Err(WeakSecret::Blank { variable });
    }
    if secret.len() < MIN_SECRET_BYTES {
        return Err(WeakSecret::Short {
            variable,
            bytes: secret.len(),
        });
    }
    Ok(())
}

pub fn decode_token<C: DeserializeOwned>(token: &str, secret: &str) -> Result<C, InvalidToken> {
    // hmac accepts an empty or blank key, and anyone can guess one
    if secret.trim().is_empty() {
        return Err(InvalidToken);
    }
    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(|_| InvalidToken)?;
    // Validation::default pins HS256 and requires exp
    let claims = decode::<Value>(token, &key, &Validation::default())
        .map_err(|_| InvalidToken)?
        .claims;
    // jsonwebtoken lets a null aud through
    if claims.get("aud").is_some() {
        return Err(InvalidToken);
    }
    serde_json::from_value(claims).map_err(|_| InvalidToken)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub sub: String,
    pub exp: usize,
    pub name: Option<String>,
    pub authority: TokenAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenAuthority {
    Platform { role: Option<String> },
    Tool { scopes: Vec<String> },
}

impl VerifiedToken {
    pub fn allows_scope(&self, required_scope: &str) -> bool {
        match &self.authority {
            TokenAuthority::Platform { .. } => true,
            TokenAuthority::Tool { scopes } => scopes.iter().any(|scope| scope == required_scope),
        }
    }
}

fn claim_present_even_when_null<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct TokenClaims {
    sub: String,
    exp: usize,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default, deserialize_with = "claim_present_even_when_null")]
    token_use: Option<Value>,
    #[serde(default)]
    scope: Option<Value>,
    #[serde(default, deserialize_with = "claim_present_even_when_null")]
    agora_use: Option<Value>,
    #[serde(default, deserialize_with = "claim_present_even_when_null")]
    geolang_use: Option<Value>,
}

pub fn verify_token(token: &str, secret: &str) -> Result<VerifiedToken, InvalidToken> {
    let claims: TokenClaims = decode_token(token, secret)?;
    if claims.sub.is_empty() || claims.agora_use.is_some() || claims.geolang_use.is_some() {
        return Err(InvalidToken);
    }
    let authority = match claims.token_use.as_ref().map(Value::as_str) {
        None => TokenAuthority::Platform { role: claims.role },
        Some(Some(TOOL_TOKEN_USE)) if claims.role.is_none() => {
            let scope = claims.scope.ok_or(InvalidToken)?;
            TokenAuthority::Tool {
                scopes: serde_json::from_value(scope).map_err(|_| InvalidToken)?,
            }
        }
        Some(_) => return Err(InvalidToken),
    };
    Ok(VerifiedToken {
        sub: claims.sub,
        exp: claims.exp,
        name: claims.name,
        authority,
    })
}

pub fn bearer_header_value<'a>(headers: &'a HeaderMap, header_name: &str) -> Option<&'a str> {
    headers
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    bearer_header_value(headers, header::AUTHORIZATION.as_str()).filter(|token| !token.is_empty())
}

pub fn subprotocol_token(headers: &HeaderMap) -> Option<&str> {
    let offered = headers.get(header::SEC_WEBSOCKET_PROTOCOL)?.to_str().ok()?;
    let mut entries = offered.split(',').map(str::trim);
    if entries.next()? != BEARER_SUBPROTOCOL {
        return None;
    }
    entries.next().filter(|token| !token.is_empty())
}

#[derive(Clone)]
pub struct TokenGate {
    secret: Option<Arc<str>>,
}

impl TokenGate {
    pub fn new(secret: Option<String>) -> Self {
        Self {
            secret: secret.map(Arc::from),
        }
    }
}

impl std::fmt::Debug for TokenGate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenGate")
            .field("enabled", &self.secret.is_some())
            .finish()
    }
}

pub async fn auth_middleware(
    State(gate): State<TokenGate>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(secret) = gate.secret.as_deref() else {
        return Ok(next.run(request).await);
    };
    if matches!(
        request.uri().path(),
        "/health" | "/healthz" | "/readyz" | "/metrics"
    ) {
        return Ok(next.run(request).await);
    }
    let token = bearer_token(request.headers()).ok_or(StatusCode::UNAUTHORIZED)?;
    let verified = verify_token(token, secret).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if !matches!(
        verified.authority,
        TokenAuthority::Platform { role: Some(_) }
    ) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::get;
    use axum::{Router, middleware};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;
    use tower::ServiceExt;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const READ_SCOPE: &str = "service:read";
    const WRITE_SCOPE: &str = "service:write";

    fn signed_with(secret: &str, claims: &Value) -> String {
        // hmac pads keys with zeros, so a zero byte signs the same as the empty key jsonwebtoken refuses
        let key = if secret.is_empty() { "\0" } else { secret };
        encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(key.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn signed(claims: &Value) -> String {
        signed_with(SECRET, claims)
    }

    fn live_expiry() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300
    }

    #[test]
    fn platform_tokens_carry_the_role_and_name_they_were_signed_with() {
        let token = signed(&json!({
            "sub": "user-1", "exp": live_expiry(), "role": "editor", "name": "Ada"
        }));
        let verified = verify_token(&token, SECRET).unwrap();
        assert_eq!(verified.sub, "user-1");
        assert_eq!(verified.name.as_deref(), Some("Ada"));
        assert_eq!(
            verified.authority,
            TokenAuthority::Platform {
                role: Some("editor".to_string())
            }
        );
    }

    #[test]
    fn a_platform_token_may_carry_no_role_and_the_service_decides() {
        let without_role = signed(&json!({"sub": "user-1", "exp": live_expiry()}));
        assert_eq!(
            verify_token(&without_role, SECRET).unwrap().authority,
            TokenAuthority::Platform { role: None }
        );
    }

    #[test]
    fn a_non_string_role_or_name_is_refused() {
        for field in ["role", "name"] {
            let token = signed(&json!({"sub": "user-1", "exp": live_expiry(), field: 7}));
            assert_eq!(verify_token(&token, SECRET), Err(InvalidToken), "{field}");
        }
    }

    #[test]
    fn tokens_fail_on_a_wrong_secret_expiry_or_empty_subject() {
        let token = signed(&json!({"sub": "user-1", "exp": live_expiry(), "role": "viewer"}));
        assert_eq!(
            verify_token(&token, "ffffffffffffffffffffffffffffffff"),
            Err(InvalidToken)
        );

        let expired = signed(&json!({"sub": "user-1", "exp": 1_000_000, "role": "viewer"}));
        assert_eq!(verify_token(&expired, SECRET), Err(InvalidToken));

        let anonymous = signed(&json!({"sub": "", "exp": live_expiry(), "role": "viewer"}));
        assert_eq!(verify_token(&anonymous, SECRET), Err(InvalidToken));

        assert_eq!(verify_token("", SECRET), Err(InvalidToken));
        assert_eq!(verify_token("not.a.token", SECRET), Err(InvalidToken));
    }

    #[test]
    fn a_token_without_exp_is_refused() {
        let token = signed(&json!({"sub": "user-1", "role": "viewer"}));
        assert_eq!(verify_token(&token, SECRET), Err(InvalidToken));
    }

    #[test]
    fn a_token_signed_with_an_empty_or_blank_secret_is_refused() {
        for secret in ["", " ", "\t\n "] {
            let token = signed_with(
                secret,
                &json!({"sub": "user-1", "exp": live_expiry(), "role": "x"}),
            );
            assert_eq!(
                verify_token(&token, secret),
                Err(InvalidToken),
                "{secret:?}"
            );
        }
    }

    #[test]
    fn a_blank_signing_secret_of_any_length_is_refused_by_name() {
        let thirty_two_spaces = " ".repeat(32);
        let forty_tabs_and_newlines = "\t\n".repeat(20);
        for secret in ["", " ", &thirty_two_spaces, &forty_tabs_and_newlines] {
            let error = check_signing_secret("SERVICE_JWT_SECRET", secret).unwrap_err();
            assert_eq!(
                error,
                WeakSecret::Blank {
                    variable: "SERVICE_JWT_SECRET"
                },
                "{secret:?}"
            );
            assert_eq!(
                error.to_string(),
                "SERVICE_JWT_SECRET is empty or only whitespace"
            );
        }
    }

    #[test]
    fn a_signing_secret_under_32_bytes_is_refused_without_printing_it() {
        let error = check_signing_secret("SERVICE_JWT_SECRET", &SECRET[..31]).unwrap_err();
        assert_eq!(
            error,
            WeakSecret::Short {
                variable: "SERVICE_JWT_SECRET",
                bytes: 31
            }
        );
        assert_eq!(
            error.to_string(),
            "SERVICE_JWT_SECRET is 31 bytes, need at least 32"
        );
    }

    #[test]
    fn a_signing_secret_of_32_bytes_is_accepted() {
        assert_eq!(check_signing_secret("SERVICE_JWT_SECRET", SECRET), Ok(()));
    }

    #[test]
    fn a_token_carrying_aud_is_refused() {
        for aud in [
            json!("agora-session"),
            json!(["agora-session"]),
            json!(7),
            json!({"service": "agora"}),
            json!(["x", 1]),
            json!(null),
        ] {
            let token = signed(&json!({
                "sub": "user-1", "exp": live_expiry(), "role": "admin", "aud": aud
            }));
            assert_eq!(verify_token(&token, SECRET), Err(InvalidToken), "{aud}");
        }
    }

    #[test]
    fn decode_token_refuses_a_token_carrying_aud() {
        for aud in [
            json!("agora-session"),
            json!(7),
            json!({"service": "agora"}),
        ] {
            let token = signed(&json!({"sub": "feed-1", "exp": live_expiry(), "aud": aud}));
            assert_eq!(
                decode_token::<Value>(&token, SECRET),
                Err(InvalidToken),
                "{aud}"
            );
        }
    }

    #[test]
    fn alg_none_is_refused() {
        // eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0 is the header {"alg":"none","typ":"JWT"}
        let header = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
        let real_token = signed(&json!({
            "sub": "user-1", "exp": live_expiry(), "role": "admin"
        }));
        let claims = real_token.split('.').nth(1).unwrap();
        assert_eq!(
            verify_token(&format!("{header}.{claims}."), SECRET),
            Err(InvalidToken)
        );
    }

    #[test]
    fn another_hmac_algorithm_is_refused() {
        let token = encode(
            &Header::new(jsonwebtoken::Algorithm::HS512),
            &json!({"sub": "user-1", "exp": live_expiry(), "role": "admin"}),
            &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(verify_token(&token, SECRET), Err(InvalidToken));
    }

    #[test]
    fn tool_tokens_need_the_exact_operation_scope() {
        let write = signed(&json!({
            "sub": "user-1",
            "exp": live_expiry(),
            "token_use": "tool",
            "scope": [WRITE_SCOPE]
        }));
        let verified = verify_token(&write, SECRET).unwrap();
        assert_eq!(verified.sub, "user-1");
        assert!(verified.allows_scope(WRITE_SCOPE));
        assert!(!verified.allows_scope(READ_SCOPE));
        assert!(!verified.allows_scope("service"));

        let wrong_service = signed(&json!({
            "sub": "user-1",
            "exp": live_expiry(),
            "token_use": "tool",
            "scope": ["other:write"]
        }));
        assert!(
            !verify_token(&wrong_service, SECRET)
                .unwrap()
                .allows_scope(WRITE_SCOPE)
        );
    }

    #[test]
    fn a_tool_token_cannot_fall_back_to_a_role() {
        let token = signed(&json!({
            "sub": "user-1",
            "exp": live_expiry(),
            "role": "admin",
            "token_use": "tool",
            "scope": [WRITE_SCOPE]
        }));
        assert_eq!(verify_token(&token, SECRET), Err(InvalidToken));
    }

    #[test]
    fn malformed_and_unknown_tool_claims_are_invalid() {
        for claims in [
            json!({"sub": "user-1", "exp": live_expiry(), "token_use": "tool"}),
            json!({"sub": "user-1", "exp": live_expiry(), "token_use": "tool", "scope": READ_SCOPE}),
            json!({"sub": "user-1", "exp": live_expiry(), "token_use": "tool", "scope": [1]}),
            json!({"sub": "", "exp": live_expiry(), "token_use": "tool", "scope": [READ_SCOPE]}),
            json!({"sub": "user-1", "exp": live_expiry(), "token_use": "other", "scope": [READ_SCOPE]}),
            json!({"sub": "user-1", "exp": live_expiry(), "token_use": 1, "scope": [READ_SCOPE]}),
        ] {
            assert_eq!(
                verify_token(&signed(&claims), SECRET),
                Err(InvalidToken),
                "{claims}"
            );
        }
    }

    #[test]
    fn platform_tokens_pass_every_scope_check() {
        let token = signed(&json!({"sub": "user-1", "exp": live_expiry(), "role": "viewer"}));
        let verified = verify_token(&token, SECRET).unwrap();
        assert!(verified.allows_scope(READ_SCOPE));
        assert!(verified.allows_scope(WRITE_SCOPE));
    }

    #[test]
    fn a_token_scoped_to_one_service_socket_is_never_a_caller() {
        for claims in [
            json!({"sub": "user-1", "exp": live_expiry(), "agora_use": "feed"}),
            json!({"sub": "user-1", "exp": live_expiry(), "agora_use": "feed", "role": "admin"}),
            json!({
                "sub": "user-1",
                "exp": live_expiry(),
                "agora_use": "feed",
                "token_use": "tool",
                "scope": [WRITE_SCOPE]
            }),
            json!({"sub": "user-1", "exp": live_expiry(), "geolang_use": "mcp", "source_role": "admin"}),
            json!({"sub": "user-1", "exp": live_expiry(), "geolang_use": "mcp", "role": "admin"}),
            json!({"sub": "user-1", "exp": live_expiry(), "geolang_use": 1}),
        ] {
            assert_eq!(
                verify_token(&signed(&claims), SECRET),
                Err(InvalidToken),
                "{claims}"
            );
        }
    }

    #[test]
    fn a_null_token_use_agora_use_or_geolang_use_is_refused() {
        for marker in ["token_use", "agora_use", "geolang_use"] {
            let token = signed(&json!({
                "sub": "user-1", "exp": live_expiry(), "role": "admin", marker: null
            }));
            assert_eq!(verify_token(&token, SECRET), Err(InvalidToken), "{marker}");
        }
    }

    #[test]
    fn decode_token_fills_a_claim_shape_the_service_owns() {
        #[derive(Deserialize)]
        struct FeedClaims {
            sub: String,
            agora_use: String,
        }
        let token = signed(&json!({"sub": "feed-1", "exp": live_expiry(), "agora_use": "feed"}));
        let claims: FeedClaims = decode_token(&token, SECRET).unwrap();
        assert_eq!(claims.sub, "feed-1");
        assert_eq!(claims.agora_use, "feed");
    }

    #[test]
    fn invalid_token_says_nothing_about_the_cause() {
        assert_eq!(InvalidToken.to_string(), "invalid or expired token");
    }

    fn authorization(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        headers
    }

    #[test]
    fn bearer_extraction_needs_the_exact_scheme() {
        assert_eq!(bearer_token(&HeaderMap::new()), None);
        assert_eq!(bearer_token(&authorization("Bearer abc")), Some("abc"));
        assert_eq!(bearer_token(&authorization("bearer abc")), None);
        assert_eq!(bearer_token(&authorization("Bearer ")), None);
        assert_eq!(bearer_token(&authorization("Bearer")), None);
        assert_eq!(bearer_token(&authorization("Basic dXNlcjpwdw==")), None);
    }

    #[test]
    fn bearer_header_value_reads_any_header_and_keeps_an_empty_token() {
        let mut headers = HeaderMap::new();
        headers.insert("x-esri-authorization", "Bearer abc".parse().unwrap());
        assert_eq!(
            bearer_header_value(&headers, "X-Esri-Authorization"),
            Some("abc")
        );
        headers.insert("x-esri-authorization", "Bearer ".parse().unwrap());
        assert_eq!(
            bearer_header_value(&headers, "x-esri-authorization"),
            Some("")
        );
        headers.insert("x-esri-authorization", "abc".parse().unwrap());
        assert_eq!(bearer_header_value(&headers, "x-esri-authorization"), None);
    }

    fn subprotocol(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, value.parse().unwrap());
        headers
    }

    #[test]
    fn a_subprotocol_offer_carries_the_token_after_the_marker() {
        assert_eq!(
            subprotocol_token(&subprotocol("bearer, jwt-here")),
            Some("jwt-here")
        );
        assert_eq!(
            subprotocol_token(&subprotocol("bearer,jwt-here")),
            Some("jwt-here")
        );
    }

    #[test]
    fn malformed_subprotocol_offers_carry_no_token() {
        for offer in [
            "bearer",
            "bearer, ",
            "jwt-here",
            "graphql-ws",
            "jwt, bearer",
            "",
        ] {
            assert_eq!(subprotocol_token(&subprotocol(offer)), None, "{offer:?}");
        }
        assert_eq!(subprotocol_token(&HeaderMap::new()), None);
    }

    fn router(secret: Option<&str>) -> Router {
        Router::new()
            .route("/ogc", get(|| async {}))
            .route("/health", get(|| async {}))
            .route("/healthz", get(|| async {}))
            .route("/readyz", get(|| async {}))
            .route("/metrics", get(|| async {}))
            .layer(middleware::from_fn_with_state(
                TokenGate::new(secret.map(str::to_owned)),
                auth_middleware,
            ))
    }

    async fn status(secret: Option<&str>, path: &str, bearer: Option<&str>) -> StatusCode {
        let mut request = axum::http::Request::builder().uri(path);
        if let Some(bearer) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        router(secret)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn the_middleware_passes_everything_without_a_secret() {
        assert_eq!(status(None, "/ogc", None).await, StatusCode::OK);
        assert_eq!(status(None, "/ogc", Some("junk")).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_middleware_leaves_health_and_metrics_open() {
        for path in ["/health", "/healthz", "/readyz", "/metrics"] {
            assert_eq!(
                status(Some(SECRET), path, None).await,
                StatusCode::OK,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn the_middleware_needs_a_valid_token_with_a_role() {
        let editor = signed(&json!({"sub": "user-1", "exp": live_expiry(), "role": "editor"}));
        assert_eq!(
            status(Some(SECRET), "/ogc", Some(&editor)).await,
            StatusCode::OK
        );

        let unknown_role =
            signed(&json!({"sub": "user-1", "exp": live_expiry(), "role": "wizard"}));
        assert_eq!(
            status(Some(SECRET), "/ogc", Some(&unknown_role)).await,
            StatusCode::OK
        );

        assert_eq!(
            status(Some(SECRET), "/ogc", None).await,
            StatusCode::UNAUTHORIZED
        );
        let refused = [
            signed(&json!({"sub": "user-1", "exp": live_expiry()})),
            signed(&json!({"sub": "user-1", "exp": 1_000_000, "role": "editor"})),
            signed(&json!({
                "sub": "user-1", "exp": live_expiry(), "token_use": "tool", "scope": [READ_SCOPE]
            })),
            signed_with(
                "ffffffffffffffffffffffffffffffff",
                &json!({
                    "sub": "user-1", "exp": live_expiry(), "role": "editor"
                }),
            ),
            "not.a.token".to_string(),
        ];
        for token in &refused {
            assert_eq!(
                status(Some(SECRET), "/ogc", Some(token)).await,
                StatusCode::UNAUTHORIZED,
                "{token}"
            );
        }
    }

    #[tokio::test]
    async fn the_middleware_refuses_tokens_when_the_secret_is_set_but_empty_or_blank() {
        for secret in ["", "  "] {
            let forged = signed_with(
                secret,
                &json!({"sub": "user-1", "exp": live_expiry(), "role": "admin"}),
            );
            assert_eq!(
                status(Some(secret), "/ogc", Some(&forged)).await,
                StatusCode::UNAUTHORIZED,
                "{secret:?}"
            );
            assert_eq!(status(Some(secret), "/health", None).await, StatusCode::OK);
        }
    }

    #[test]
    fn debug_does_not_print_the_secret() {
        let rendered = format!("{:?}", TokenGate::new(Some("s3cr3t-value".to_string())));
        assert!(!rendered.contains("s3cr3t-value"), "{rendered}");
    }
}
