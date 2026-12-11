use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use ureq::{
    Agent, Body, SendBody,
    http::{Request, Response},
    middleware::MiddlewareNext,
    tls::{RootCerts, TlsConfig, TlsProvider},
};

use crate::error::Error;

pub(crate) const USER_AGENT: &str = concat!(
    "BugRaiser/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/mohi2006august/Vulnerabilities-issuer)"
);

/// Refuses requests once `bugraiser stop` has been run and logs each request at
/// debug level (`RUST_LOG=bugraiser=debug`). Headers, which may hold tokens, are
/// never logged.
fn observe(
    request: Request<SendBody>,
    next: MiddlewareNext,
) -> Result<Response<Body>, ureq::Error> {
    crate::scan::check_stop().map_err(|error| ureq::Error::Other(Box::new(error)))?;
    let (method, uri) = (request.method().clone(), request.uri().clone());
    let started = Instant::now();
    let result = next.handle(request);
    match &result {
        Ok(response) => {
            tracing::debug!(%method, %uri, status = response.status().as_u16(), elapsed = ?started.elapsed(), "HTTP request")
        }
        Err(error) => tracing::debug!(%method, %uri, %error, "HTTP request failed"),
    }
    result
}

/// One client configuration for every outbound request: OS trust store, a hard
/// timeout, an identifying user agent, and no automatic redirects so callers can
/// scope-check each hop themselves.
pub(crate) fn agent() -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(30)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .user_agent(USER_AGENT)
        .middleware(observe)
        .build()
        .into()
}

pub(crate) fn read_body(response: &mut Response<Body>, limit: u64) -> Result<String, Error> {
    Ok(response
        .body_mut()
        .with_config()
        .limit(limit)
        .lossy_utf8(true)
        .read_to_string()?)
}
