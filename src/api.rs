//! Loopback HTTP API with per-user roles, rate limits, and audit attribution.

use std::{env, net::SocketAddr, sync::Arc};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{
        HeaderMap, Method, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use clap::ValueEnum;
use constant_time_eq::constant_time_eq;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    MAX_IMPORT_BYTES,
    cli::Progress,
    disclosure::deadlines,
    intel::duplicate_groups,
    report::{ReportTemplate, render_report, sarif_inputs},
    store::{ApiError, AppState, AuditCheck, Finding, NewFinding, Role},
};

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

#[derive(Deserialize)]
pub(crate) struct ReportQuery {
    template: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ProgressUpdate {
    status: String,
}

#[derive(Deserialize)]
pub(crate) struct NewEvidence {
    contents: String,
}

#[derive(Deserialize)]
pub(crate) struct AnchorQuery {
    expected: Option<String>,
}

fn bad_request(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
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

/// Evidence metadata for one finding. Reviewers only (see the middleware).
pub(crate) async fn list_evidence(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.get_finding(&id)?;
    let items = state
        .list_evidence(&id)?
        .into_iter()
        .map(|(evidence_id, bytes, created_at)| {
            json!({ "id": evidence_id, "bytes": bytes, "created_at": created_at })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!(items)))
}

/// Stores redacted text evidence (sealed when an evidence key is configured).
pub(crate) async fn add_evidence(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Json(input): Json<NewEvidence>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let evidence_id = state.add_evidence(&id, &input.contents)?;
    Ok((StatusCode::CREATED, Json(json!({ "id": evidence_id }))))
}

/// One evidence record as text, decrypted if needed.
pub(crate) async fn get_evidence(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
) -> Result<String, ApiError> {
    state.export_evidence(&id)
}

/// A Markdown report draft. Nothing is written or sent.
pub(crate) async fn draft_report(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ReportQuery>,
) -> Result<Response, ApiError> {
    let template = match query.template.as_deref().unwrap_or("security") {
        "security" => ReportTemplate::Security,
        "bug" => ReportTemplate::Bug,
        "website" => ReportTemplate::Website,
        _ => return Err(bad_request("template must be security, bug, or website")),
    };
    let report = render_report(&state.get_finding(&id)?, &template);
    Ok(([(CONTENT_TYPE, "text/markdown; charset=utf-8")], report).into_response())
}

/// Records disclosure progress, with the same transitions as `findings mark`.
pub(crate) async fn record_progress(
    Extension(state): Extension<AppState>,
    Path(id): Path<String>,
    Json(input): Json<ProgressUpdate>,
) -> Result<Json<Finding>, ApiError> {
    let progress = Progress::from_str(&input.status, true)
        .map_err(|_| bad_request("status must be submitted, acknowledged, fixed, or disclosed"))?;
    let (to, from) = progress.transition();
    Ok(Json(state.set_status(&id, from, to, None)?))
}

/// Submitted findings with their follow-up and disclosure dates (Unix seconds).
pub(crate) async fn disclosure_status(
    Extension(state): Extension<AppState>,
) -> Result<Json<Value>, ApiError> {
    let entries = state
        .submissions()?
        .into_iter()
        .map(|(finding, submitted_at)| {
            let (follow_up_due, disclosure_deadline) = deadlines(submitted_at, &finding.status);
            json!({
                "id": finding.id,
                "title": finding.title,
                "status": finding.status,
                "submitted_at": submitted_at,
                "follow_up_due": follow_up_due,
                "disclosure_deadline": disclosure_deadline
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!(entries)))
}

/// Groups of stored findings that look like the same issue.
pub(crate) async fn duplicates(
    Extension(state): Extension<AppState>,
) -> Result<Json<Value>, ApiError> {
    let findings = state.all_findings()?;
    let groups = duplicate_groups(&findings)
        .into_iter()
        .map(|group| {
            group
                .iter()
                .map(|finding| json!({ "id": finding.id, "title": finding.title, "status": finding.status }))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    Ok(Json(json!(groups)))
}

/// Recomputes the audit hash chain, optionally checking a recorded anchor.
pub(crate) async fn verify_audit(
    Extension(state): Extension<AppState>,
    Query(query): Query<AnchorQuery>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        match state.verify_audit(query.expected.as_deref())? {
            AuditCheck::Intact { entries, head } => {
                json!({ "intact": true, "entries": entries, "head": head })
            }
            AuditCheck::Altered(id) => json!({ "intact": false, "altered_entry": id }),
            AuditCheck::AnchorMissing => json!({ "intact": false, "anchor_missing": true }),
        },
    ))
}

/// Imports a JSON array of findings or a SARIF 2.1.0 log (up to 8 MiB). Every
/// imported finding needs review; already stored fingerprints are skipped.
pub(crate) async fn import(
    Extension(state): Extension<AppState>,
    Path(format): Path<String>,
    body: String,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let inputs = match format.as_str() {
        "json" => serde_json::from_str::<Vec<NewFinding>>(&body)
            .map_err(|_| bad_request("the body must be a JSON array of findings"))?,
        "sarif" => sarif_inputs(&body).map_err(|_| bad_request("the body must be SARIF 2.1.0"))?,
        _ => {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                "format must be json or sarif",
            ));
        }
    };
    let total = inputs.len();
    let stored = state.add_findings(inputs, Some(&format!("{format} import via API")))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "stored": stored.len(), "skipped": total - stored.len() })),
    ))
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
    // Viewers read findings, drafts, and status; evidence may hold sensitive
    // reproduction details, so only reviewers see it.
    if role == Role::Viewer
        && (request.method() != Method::GET || request.uri().path().contains("/evidence"))
    {
        return ApiError(
            StatusCode::FORBIDDEN,
            "viewers can only read findings, drafts, and status",
        )
        .into_response();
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
        .route(
            "/api/v1/findings/{id}/evidence",
            get(list_evidence).post(add_evidence),
        )
        .route("/api/v1/findings/{id}/report", get(draft_report))
        .route("/api/v1/findings/{id}/progress", post(record_progress))
        .route("/api/v1/evidence/{id}", get(get_evidence))
        .route("/api/v1/disclosure/status", get(disclosure_status))
        .route("/api/v1/duplicates", get(duplicates))
        .route("/api/v1/audit/verify", get(verify_audit))
        .route(
            "/api/v1/import/{format}",
            post(import).layer(DefaultBodyLimit::max(MAX_IMPORT_BYTES as usize)),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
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

        // Review workflow routes.
        let evidence = r#"{"contents":"steps: token=hunter2"}"#;
        let evidence_path = format!("/api/v1/findings/{id}/evidence");
        assert_eq!(
            status(call(&app, "POST", &evidence_path, Some(&viewer), Some(evidence)).await),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(call(&app, "GET", &evidence_path, Some(&viewer), None).await),
            StatusCode::FORBIDDEN
        );
        let (added, body) = call(
            &app,
            "POST",
            &evidence_path,
            Some(&reviewer),
            Some(evidence),
        )
        .await;
        assert_eq!(added, StatusCode::CREATED);
        let evidence_id = body["id"].as_str().unwrap().to_owned();
        let (_, listed) = call(&app, "GET", &evidence_path, Some(&reviewer), None).await;
        assert_eq!(listed[0]["id"], evidence_id.as_str());
        assert_eq!(
            status(
                call(
                    &app,
                    "GET",
                    &format!("/api/v1/evidence/{evidence_id}"),
                    Some(&viewer),
                    None
                )
                .await
            ),
            StatusCode::FORBIDDEN
        );
        let raw = app
            .clone()
            .oneshot(
                axum::http::Request::get(format!("/api/v1/evidence/{evidence_id}"))
                    .header(AUTHORIZATION, format!("Bearer {reviewer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let text = axum::body::to_bytes(raw.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(&text[..], b"steps: token=[REDACTED]");

        let report = app
            .clone()
            .oneshot(
                axum::http::Request::get(format!("/api/v1/findings/{id}/report?template=bug"))
                    .header(AUTHORIZATION, format!("Bearer {viewer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(report.status(), StatusCode::OK);
        assert!(
            report.headers()[CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/markdown")
        );
        assert_eq!(
            status(
                call(
                    &app,
                    "GET",
                    &format!("/api/v1/findings/{id}/report?template=x"),
                    Some(&viewer),
                    None
                )
                .await
            ),
            StatusCode::BAD_REQUEST
        );

        let progress = format!("/api/v1/findings/{id}/progress");
        assert_eq!(
            status(
                call(
                    &app,
                    "POST",
                    &progress,
                    Some(&reviewer),
                    Some(r#"{"status":"fixed"}"#)
                )
                .await
            ),
            StatusCode::CONFLICT
        );
        let (_, submitted) = call(
            &app,
            "POST",
            &progress,
            Some(&reviewer),
            Some(r#"{"status":"submitted"}"#),
        )
        .await;
        assert_eq!(submitted["status"], "submitted");
        let (_, disclosure) = call(
            &app,
            "GET",
            "/api/v1/disclosure/status",
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(disclosure[0]["id"], id);
        assert!(disclosure[0]["follow_up_due"].is_i64());

        let sarif = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep"}},"results":[{"ruleId":"CVE-2021-1","message":{"text":"API finding"}}]}]}"#;
        let (imported, counts) = call(
            &app,
            "POST",
            "/api/v1/import/sarif",
            Some(&reviewer),
            Some(sarif),
        )
        .await;
        assert_eq!(
            (imported, counts["stored"].as_u64()),
            (StatusCode::CREATED, Some(1))
        );
        assert_eq!(
            status(
                call(
                    &app,
                    "POST",
                    "/api/v1/import/xml",
                    Some(&reviewer),
                    Some(sarif)
                )
                .await
            ),
            StatusCode::NOT_FOUND
        );
        // Larger than the 64 KiB default limit; the import route allows 8 MiB.
        let large = format!(
            "[{}]",
            vec![r#"{"title":"pad","target":"p","scanner":"s","references":["CVE-2021-1"]}"#; 1500]
                .join(",")
        );
        assert!(large.len() > MAX_BODY_BYTES);
        let (imported, counts) = call(
            &app,
            "POST",
            "/api/v1/import/json",
            Some(&reviewer),
            Some(&large),
        )
        .await;
        assert_eq!(
            (
                imported,
                counts["stored"].as_u64(),
                counts["skipped"].as_u64()
            ),
            (StatusCode::CREATED, Some(1), Some(1499))
        );
        let (_, groups) = call(&app, "GET", "/api/v1/duplicates", Some(&viewer), None).await;
        assert!(
            groups
                .as_array()
                .unwrap()
                .iter()
                .any(|group| group.as_array().unwrap().len() == 2)
        );
        let (_, audit) = call(&app, "GET", "/api/v1/audit/verify", Some(&viewer), None).await;
        assert_eq!(audit["intact"], true);
        let anchor = format!("/api/v1/audit/verify?expected={}", "0".repeat(64));
        assert_eq!(
            call(&app, "GET", &anchor, Some(&viewer), None).await.1["anchor_missing"],
            true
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
