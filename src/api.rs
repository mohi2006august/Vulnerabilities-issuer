//! Loopback HTTP API with per-user roles, rate limits, and audit attribution.

use std::{env, net::SocketAddr, sync::Arc};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use constant_time_eq::constant_time_eq;
use serde::Deserialize;
use serde_json::json;

use crate::store::{ApiError, AppState, Finding, NewFinding, Role};

pub(crate) const MAX_BODY_BYTES: usize = 64 * 1024;
pub(crate) const API_PAGE_SIZE: u32 = 100;

#[derive(Deserialize)]
pub(crate) struct ReviewDecision {
    pub(crate) decision: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct FindingsQuery {
    pub(crate) limit: Option<u32>,
    pub(crate) offset: Option<u32>,
}

pub(crate) async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

pub(crate) async fn list_findings(
    Extension(state): Extension<AppState>,
    Query(query): Query<FindingsQuery>,
) -> Result<Json<Vec<Finding>>, ApiError> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=API_PAGE_SIZE).contains(&limit) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    Ok(Json(state.list_findings(limit, query.offset.unwrap_or(0))?))
}

pub(crate) async fn create_finding(
    Extension(state): Extension<AppState>,
    Json(input): Json<NewFinding>,
) -> Result<(StatusCode, Json<Finding>), ApiError> {
    let finding = state.add_finding(input)?;
    Ok((StatusCode::CREATED, Json(finding)))
}

pub(crate) async fn decide_finding(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Json(input): Json<ReviewDecision>,
) -> Result<Json<Finding>, ApiError> {
    Ok(Json(state.decide_finding(&id, &input.decision)?))
}

pub(crate) async fn get_finding(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let finding = state.get_finding(&id)?;
    let audit = state.audit_trail(&id)?;
    Ok(Json(json!({ "finding": finding, "audit": audit })))
}

pub(crate) fn api_token_matches(headers: &HeaderMap, expected: &str) -> bool {
    let Some(provided) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

/// Authenticates the bearer token (the operator's `BUGRAISER_API_TOKEN` or an API
/// user's token), enforces the user's role and rate limit, and gives handlers a
/// state that attributes audit entries to that user.
pub(crate) async fn require_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Response {
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let identity = match provided {
        None => None,
        Some(_)
            if state
                .api_token
                .as_deref()
                .is_some_and(|expected| api_token_matches(&headers, expected)) =>
        {
            Some(("operator".to_owned(), Role::Reviewer))
        }
        Some(token) => match state.user_for_token(token) {
            Ok(identity) => identity,
            Err(error) => return error.into_response(),
        },
    };
    let Some((name, role)) = identity else {
        return ApiError(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    };
    if request.method() != axum::http::Method::GET && role == Role::Viewer {
        return ApiError(StatusCode::FORBIDDEN, "viewers can only read").into_response();
    }
    if !state.within_rate_limit(&name) {
        return ApiError(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    request
        .extensions_mut()
        .insert(state.with_actor(&format!("api:{name}")));
    let response = next.run(request).await;
    tracing::info!(%method, path, user = name, status = response.status().as_u16(), "API request");
    response
}

pub(crate) async fn serve(
    state: AppState,
    configured_port: Option<u16>,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = match env::var("BUGRAISER_API_TOKEN") {
        Ok(api_token) => {
            if !(32..=4096).contains(&api_token.len())
                || !api_token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "BUGRAISER_API_TOKEN must be 32 to 4096 visible ASCII characters",
                )
                .into());
            }
            state.with_api_token(Arc::from(api_token))
        }
        Err(_)
            if state
                .list_users()?
                .iter()
                .any(|user| user.revoked_at.is_none()) =>
        {
            state
        }
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "set BUGRAISER_API_TOKEN to a random value of at least 32 ASCII characters, or add an API user with `bugraiser users add`",
            )
            .into());
        }
    };
    let port = match env::var("BUGRAISER_PORT") {
        Ok(value) => value.parse::<u16>()?,
        Err(_) => configured_port.unwrap_or(3000),
    };
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("BugRaiser API listening on http://{address}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/findings", get(list_findings).post(create_finding))
        .route("/api/v1/findings/{id}", get(get_finding))
        .route("/api/v1/findings/{id}/decision", post(decide_finding))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_token,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::API_REQUESTS_PER_MINUTE;
    use axum::{body::Body, http::HeaderValue};
    use tower::ServiceExt;

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = axum::http::Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_owned())
            }
            None => Body::empty(),
        };
        let response = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn routes_enforce_tokens_roles_limits_and_attribution() {
        let state = AppState::open(":memory:").unwrap();
        let viewer = state.add_user("viewer", Role::Viewer).unwrap();
        let reviewer = state.add_user("reviewer", Role::Reviewer).unwrap();
        let operator = "operator-token-0123456789abcdef0123";
        let app = router(state.clone().with_api_token(Arc::from(operator)));
        let finding = r#"{"title":"API finding","target":"local","scanner":"manual"}"#;
        let status = |result: (StatusCode, serde_json::Value)| result.0;

        assert_eq!(
            status(call(&app, "GET", "/api/v1/findings", None, None).await),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(call(&app, "GET", "/api/v1/findings", Some("wrong"), None).await),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(call(&app, "GET", "/api/v1/health", Some(&viewer), None).await),
            StatusCode::OK
        );
        assert_eq!(
            status(
                call(
                    &app,
                    "POST",
                    "/api/v1/findings",
                    Some(&viewer),
                    Some(finding)
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        let (created_status, created) = call(
            &app,
            "POST",
            "/api/v1/findings",
            Some(&reviewer),
            Some(finding),
        )
        .await;
        assert_eq!(created_status, StatusCode::CREATED);
        assert_eq!(
            status(
                call(
                    &app,
                    "POST",
                    "/api/v1/findings",
                    Some(&reviewer),
                    Some(finding)
                )
                .await
            ),
            StatusCode::CONFLICT
        );
        let id = created["id"].as_str().unwrap();
        let (decided_status, decided) = call(
            &app,
            "POST",
            &format!("/api/v1/findings/{id}/decision"),
            Some(operator),
            Some(r#"{"decision":"approved"}"#),
        )
        .await;
        assert_eq!(
            (decided_status, decided["status"].as_str()),
            (StatusCode::OK, Some("approved"))
        );
        let (_, detail) = call(
            &app,
            "GET",
            &format!("/api/v1/findings/{id}"),
            Some(&viewer),
            None,
        )
        .await;
        let actors = detail["audit"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["actor"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actors, ["api:reviewer", "api:operator"]);
        assert_eq!(
            status(call(&app, "GET", "/api/v1/findings/missing", Some(&viewer), None).await),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(
                call(
                    &app,
                    "GET",
                    "/api/v1/findings?limit=101",
                    Some(&viewer),
                    None
                )
                .await
            ),
            StatusCode::BAD_REQUEST
        );
        let oversized = format!(
            r#"{{"title":"{}","target":"t","scanner":"s"}}"#,
            "x".repeat(70 * 1024)
        );
        assert_eq!(
            status(
                call(
                    &app,
                    "POST",
                    "/api/v1/findings",
                    Some(&reviewer),
                    Some(&oversized)
                )
                .await
            ),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        state.revoke_user("viewer").unwrap();
        assert_eq!(
            status(call(&app, "GET", "/api/v1/health", Some(&viewer), None).await),
            StatusCode::UNAUTHORIZED
        );
        let mut last = StatusCode::OK;
        for _ in 0..API_REQUESTS_PER_MINUTE {
            last = status(call(&app, "GET", "/api/v1/health", Some(&reviewer), None).await);
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn api_requires_an_exact_bearer_token() {
        let expected = "0123456789abcdef0123456789abcdef";
        let mut headers = HeaderMap::new();
        assert!(!api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef0123456789abc0"),
        );
        assert!(!api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef"),
        );
        assert!(api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("0123456789abcdef0123456789abcdef"),
        );
        assert!(!api_token_matches(&headers, expected));
    }
}
