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
    let app = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/findings", get(list_findings).post(create_finding))
        .route("/api/v1/findings/{id}", get(get_finding))
        .route("/api/v1/findings/{id}/decision", post(decide_finding))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_token,
        ))
        .with_state(state);
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("BugRaiser API listening on http://{address}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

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
