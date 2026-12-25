// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Storage backend driver to access blobs on container image registry.
use std::collections::HashMap;
use std::error::Error;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, thread};

use arc_swap::{ArcSwap, ArcSwapOption};
use base64::Engine;
pub use http::header::HeaderMap;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, HeaderValue};
use http::{Method, StatusCode};
use url::{ParseError, Url};

use nydus_api::RegistryConfig;
use nydus_utils::metrics::BackendMetrics;

use crate::backend::connection::{
    Connection, ConnectionConfig, ConnectionError, ReqBody, check_range_status,
};
use crate::backend::request;
use crate::backend::request::is_success_status;
use crate::backend::{
    BackendContext, BackendError, BackendResult, BlobBackend, BlobReader, redact_url,
};

const REGISTRY_CLIENT_ID: &str = "nydus-registry-client";
const HEADER_AUTHORIZATION: &str = "Authorization";
const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";

const REGISTRY_DEFAULT_TOKEN_EXPIRATION: u64 = 10 * 60; // in seconds
const REGISTRY_CONFIG_POLL_INTERVAL: u64 = 5; // in seconds

// Refresh tokens this many seconds before they expire to avoid using an expired token.
const REGISTRY_TOKEN_REFRESH_MARGIN: u64 = 20; // in seconds
// Hard cap on the proactive-refresh jitter window, however long-lived the token is.
const REGISTRY_TOKEN_REFRESH_JITTER_MAX: u64 = 5 * 60; // in seconds
// The jitter window is this fraction of the token's lifetime.
const REGISTRY_TOKEN_REFRESH_JITTER_DIVISOR: u64 = 10;
// Ceiling on the exponential backoff between failed proactive refresh attempts.
const REGISTRY_TOKEN_REFRESH_BACKOFF_MAX: u64 = 10 * 60; // in seconds

/// A per-call random `u64`.
///
/// `RandomState` is seeded from the OS per instance, which is all the entropy the
/// refresh jitter needs — cheaper than pulling `rand` into `nydus-storage` for it.
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// Width of the proactive-refresh jitter window for a token living `ttl_secs`.
///
/// Proportional rather than flat. Nodes that pulled the same image at the same moment
/// hold tokens that expire at the same moment, so the window has to be wide enough to
/// actually decorrelate a fleet — a fixed handful of seconds is not. One tenth of the
/// lifetime spreads them while staying small next to the TTL, and the cap keeps a
/// long-lived token from being thrown away absurdly early.
fn token_refresh_jitter_max(ttl_secs: u64) -> u64 {
    (ttl_secs / REGISTRY_TOKEN_REFRESH_JITTER_DIVISOR).min(REGISTRY_TOKEN_REFRESH_JITTER_MAX)
}

/// Epoch second at which a token issued at `now` with `ttl_secs` of life should be refreshed.
///
/// Never later than the expiry and never earlier than `now`: for a very short-lived token
/// the margin plus jitter can exceed the whole lifetime, in which case the honest answer is
/// "refresh immediately" rather than a time in the past.
fn token_refresh_at(now: u64, ttl_secs: u64) -> u64 {
    let jitter_max = token_refresh_jitter_max(ttl_secs);
    let jitter = if jitter_max == 0 {
        0
    } else {
        random_u64() % (jitter_max + 1)
    };
    let lead = REGISTRY_TOKEN_REFRESH_MARGIN.saturating_add(jitter);
    now.saturating_add(ttl_secs).saturating_sub(lead).max(now)
}

/// Error codes related to registry storage backend operations.
///
/// Named `RegistryBackendError` rather than `RegistryError` so it does not read as the same
/// type as `registry_client::RegistryError`, which is a different thing in the same workspace
/// (the OCI distribution client used by nydusify). The two never meet in one file today, so
/// this is about a reader not being misled rather than a name clash.
#[derive(Debug, thiserror::Error)]
pub enum RegistryBackendError {
    /// A registry failure described only by a message.
    #[error("failed to access blob from registry, {0}")]
    Common(String),
    /// The blob URL is malformed.
    #[error("failed to parse URL {0}, {1}")]
    Url(String, #[source] ParseError),
    /// The HTTP request could not be issued.
    #[error("failed to issue request, {0}")]
    Request(#[source] ConnectionError),
    /// The registry URL scheme is not supported.
    #[error("invalid scheme, {0}")]
    Scheme(String),
    /// The registry refused, or did not supply, an authentication token.
    #[error("registry authentication failed, {0}")]
    Auth(String),
    /// An https registry named a non-https token realm, which would receive the credentials.
    #[error("refusing to send registry credentials to the non-https token realm {0}")]
    InsecureTokenRealm(String),
    /// The backend could not be set up from its configuration.
    #[error("{0}")]
    Config(String),
    /// The request did not reach the registry.
    #[error("network transport error, {0}")]
    Transport(#[source] std::io::Error),
    #[cfg(feature = "backend-dragonfly-proxy")]
    /// The Dragonfly proxy rejected the request.
    ///
    /// Rendered with `Debug`, as it always has been -- see `BackendError`.
    #[error("proxy error: {0:?}")]
    Proxy(#[source] request::RequestError),
}

impl From<RegistryBackendError> for BackendError {
    fn from(error: RegistryBackendError) -> Self {
        // Proxy errors must surface as BackendError::Request so that
        // retry_op's is_proxy_forbidden/is_proxy_limited checks match.
        #[cfg(feature = "backend-dragonfly-proxy")]
        if let RegistryBackendError::Proxy(e) = error {
            return BackendError::Request(e);
        }
        BackendError::Registry(error)
    }
}

type RegistryResult<T> = std::result::Result<T, RegistryBackendError>;

/// Convert a `RequestError` into a `RegistryBackendError`, preserving proxy error types
/// so that retry_op's is_proxy_forbidden/is_proxy_limited checks work correctly.
fn request_err_to_registry(e: request::RequestError) -> RegistryBackendError {
    match e {
        request::RequestError::Connection(ce) => RegistryBackendError::Request(ce),
        #[cfg(feature = "backend-dragonfly-proxy")]
        e @ request::RequestError::Proxy(_) => RegistryBackendError::Proxy(e),
        other => {
            RegistryBackendError::Request(ConnectionError::ErrorWithMsg(format!("{:?}", other)))
        }
    }
}

/// Statuses an object store answers a dead presigned link with.
fn is_dead_link_status(status: StatusCode) -> bool {
    [
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::GONE,
    ]
    .contains(&status)
}

/// Convert a request::Response into a RegistryResult, checking status if needed.
fn respond(resp: request::Response, catch_status: bool) -> RegistryResult<request::Response> {
    if !catch_status || is_success_status(resp.status()) {
        Ok(resp)
    } else {
        let status = resp.status();
        let msg = resp
            .text()
            .unwrap_or_else(|e| format!("failed to read response body: {}", e));
        Err(RegistryBackendError::Request(ConnectionError::from_status(
            status, msg,
        )))
    }
}

/// Split a `WWW-Authenticate` value into `(scheme, params)` challenges.
///
/// Parameter names are lowercased; quoted values are unquoted (with backslash escapes) and may
/// contain `,` and `=`. A malformed parameter is skipped rather than failing the challenge.
fn parse_challenges(source: &str) -> Vec<(String, HashMap<String, String>)> {
    // Split at commas outside quoted strings.
    let mut items = Vec::new();
    let (mut cur, mut quoted, mut escaped) = (String::new(), false, false);
    for c in source.chars() {
        match c {
            _ if escaped => {
                cur.push(c);
                escaped = false;
            }
            '\\' if quoted => {
                cur.push(c);
                escaped = true;
            }
            '"' => {
                cur.push(c);
                quoted = !quoted;
            }
            ',' if !quoted => items.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    items.push(cur);

    let mut challenges: Vec<(String, HashMap<String, String>)> = Vec::new();
    for item in items.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
        // An item whose first token is not followed by `=` starts a new challenge:
        // `Scheme` or `Scheme key=value`.
        let first_end = item.find([' ', '\t', '=']).unwrap_or(item.len());
        let param = if item[first_end..].trim_start().starts_with('=') {
            item
        } else {
            challenges.push((item[..first_end].to_string(), HashMap::new()));
            item[first_end..].trim()
        };
        let Some((challenge, (key, value))) = challenges.last_mut().zip(param.split_once('='))
        else {
            continue;
        };
        let value = value.trim();
        let value = match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            Some(inner) => {
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    out.push(if c == '\\' {
                        chars.next().unwrap_or(c)
                    } else {
                        c
                    });
                }
                out
            }
            None => value.to_string(),
        };
        challenge.1.insert(key.trim().to_ascii_lowercase(), value);
    }
    challenges
}

#[derive(Default)]
struct Cache(RwLock<String>);

impl Cache {
    fn new(val: String) -> Self {
        Cache(RwLock::new(val))
    }

    fn get(&self) -> String {
        let cached_guard = self.0.read().unwrap();
        if !cached_guard.is_empty() {
            return cached_guard.clone();
        }
        String::new()
    }

    fn set(&self, last: &str, current: String) {
        if last != current {
            let mut cached_guard = self.0.write().unwrap();
            *cached_guard = current;
        }
    }
}

enum ConfigAuthUpdate {
    Clear,
    Basic(String),
    RefreshBearer(BearerAuth),
}

#[derive(Default)]
struct HashCache<T>(RwLock<HashMap<String, T>>);

impl<T> HashCache<T> {
    fn new() -> Self {
        HashCache(RwLock::new(HashMap::new()))
    }

    fn get(&self, key: &str) -> Option<T>
    where
        T: Clone,
    {
        let cached_guard = self.0.read().unwrap();
        cached_guard.get(key).cloned()
    }

    fn set(&self, key: String, value: T) {
        let mut cached_guard = self.0.write().unwrap();
        cached_guard.insert(key, value);
    }

    fn remove(&self, key: &str) {
        let mut cached_guard = self.0.write().unwrap();
        cached_guard.remove(key);
    }
}

#[derive(Clone, serde::Deserialize)]
struct TokenResponse {
    /// Registry token string.
    /// This field might vary depending on the registry server.
    #[serde(default)]
    token: String,
    #[serde(default)]
    access_token: String,
    /// Registry token period of validity, in seconds.
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    REGISTRY_DEFAULT_TOKEN_EXPIRATION
}

impl TokenResponse {
    // Extract the bearer token from the registry auth server response
    fn from_resp(resp: request::Response) -> RegistryResult<Self> {
        let body = resp.text().map_err(|e| {
            RegistryBackendError::Auth(format!(
                "failed to read the registry auth server response: {:?}",
                e
            ))
        })?;
        let mut token: TokenResponse = serde_json::from_str(&body).map_err(|e| {
            RegistryBackendError::Auth(format!(
                "failed to decode registry auth server response: {:?}",
                e
            ))
        })?;

        if token.token.is_empty() {
            if token.access_token.is_empty() {
                return Err(RegistryBackendError::Auth(
                    "failed to get auth token from registry".to_string(),
                ));
            }
            token.token = token.access_token.clone();
        }
        Ok(token)
    }
}

#[derive(Debug)]
struct BasicAuth {
    #[allow(unused)]
    realm: String,
}

#[derive(Debug, Clone)]
struct BearerAuth {
    realm: String,
    service: String,
    scope: String,
}

#[derive(Debug)]
enum Auth {
    #[allow(dead_code)]
    Basic(BasicAuth),
    Bearer(BearerAuth),
}

pub struct Scheme(AtomicBool);

impl Scheme {
    fn new(value: bool) -> Self {
        Scheme(AtomicBool::new(value))
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.load(Ordering::Relaxed) {
            write!(f, "https")
        } else {
            write!(f, "http")
        }
    }
}

struct RegistryState {
    id: String,
    // HTTP scheme like: https, http
    scheme: Scheme,
    host: String,
    // Image repo name like: library/ubuntu
    repo: String,
    // Retry limit for read operation
    retry_limit: u8,
    // When true, skip TLS certificate verification AND allow HTTPS-to-HTTP fallback.
    // When false (default), TLS errors propagate as-is without falling back to HTTP.
    skip_verify: bool,
    // Scheme specified for blob server
    blob_url_scheme: String,
    // Replace registry redirected url host with the given host
    blob_redirected_host: String,
    // Cache bearer token (get from registry authentication server) or basic authentication auth string.
    // We need use it to reduce the pressure on token authentication server or reduce the base64 compute workload for every request.
    // Use RwLock here to avoid using mut backend trait object.
    // Example: RwLock<"Bearer <token>">
    //          RwLock<"Basic base64(<username:password>)">
    cached_auth: Cache,
    // Cache the last registry_auth value observed from the dynamic config API.
    cached_config_auth: Cache,
    // Cache for the HTTP method when getting auth, it is "true" when using "GET" method.
    // Due to the different implementations of various image registries, auth requests
    // may use the GET or POST methods, we need to cache the method after the
    // fallback, so it can be reused next time and reduce an unnecessary request.
    cached_auth_using_http_get: HashCache<bool>,
    // Cache 30X redirect url
    // Example: RwLock<HashMap<"<blob_id>", "<redirected_url>">>
    cached_redirect: HashCache<String>,
    // The epoch timestamp of token expiration, which is obtained from the registry server.
    token_expired_at: ArcSwapOption<u64>,
    // The epoch timestamp at which the background thread should proactively refresh the
    // token: the expiry less a safety margin and a per-process jitter proportional to the
    // token's lifetime (see `token_refresh_at`). Derived from `token_expired_at`, so the
    // two are always set and cleared together.
    token_refresh_at: ArcSwapOption<u64>,
    // Cache bearer auth for refreshing token.
    cached_bearer_auth: ArcSwapOption<BearerAuth>,
}

impl RegistryState {
    fn url(&self, path: &str, query: &[&str]) -> std::result::Result<String, ParseError> {
        let path = if query.is_empty() {
            format!("/v2/{}{}", self.repo, path)
        } else {
            format!("/v2/{}{}?{}", self.repo, path, query.join("&"))
        };
        let url = format!("{}://{}", self.scheme, self.host.as_str());
        let url = Url::parse(url.as_str())?;
        let url = url.join(path.as_str())?;

        Ok(url.to_string())
    }

    /// Whether a failed request looks like "we spoke TLS to a plaintext
    /// registry", the one condition under which an https reader is allowed to
    /// downgrade to http (and only with `skip_verify`).
    ///
    /// KNOWN GAP: the matched strings are OpenSSL's, from when this client used
    /// it. On rustls the same situation surfaces as
    /// `InvalidMessage(InvalidContentType)`, which matches none of them, so the
    /// fallback does not fire. Widening it is a plaintext downgrade and wants
    /// its own change. Verified against a local plain-HTTP listener: an https
    /// reader with `skip_verify` fails outright rather than falling back.
    fn needs_fallback_http(&self, e: &dyn Error) -> bool {
        if !self.skip_verify {
            return false;
        }
        match e.source() {
            Some(err) => match err.source() {
                Some(err) => {
                    if !self.scheme.0.load(Ordering::Relaxed) {
                        return false;
                    }
                    let msg = err.to_string().to_lowercase();
                    // If we attempt to establish a TLS connection with the HTTP registry server,
                    // we are likely to encounter these types of error:
                    // https://github.com/openssl/openssl/blob/6b3d28757620e0781bb1556032bb6961ee39af63/crypto/err/openssl.txt#L1574
                    // https://github.com/containerd/nerdctl/blob/225a70bdc3b93cdb00efac7db1ceb50c098a8a16/pkg/cmd/image/push.go#LL135C66-L135C66
                    let fallback = msg.contains("wrong version number")
                        || msg.contains("connection refused")
                        || msg.to_lowercase().contains("ssl");
                    if fallback {
                        warn!("fallback to http due to tls connection error: {}", err);
                    }
                    fallback
                }
                None => false,
            },
            None => false,
        }
    }

    fn get_config_auth(&self) -> String {
        nydus_utils::config::get(&self.id, &nydus_utils::config::Keys::RegistryAuth)
    }

    fn set_config_auth(&self, auth: Option<String>) {
        if let Some(auth) = auth {
            nydus_utils::config::set(
                &self.id,
                &nydus_utils::config::Keys::RegistryAuth,
                auth.clone(),
            );
        }
    }

    fn clear_cached_auth(&self) {
        let last_cached_auth = self.cached_auth.get();
        self.cached_auth.set(&last_cached_auth, String::new());
        self.token_expired_at.store(None);
        self.token_refresh_at.store(None);
    }

    fn detect_config_auth_update(&self) -> Option<ConfigAuthUpdate> {
        let last_config_auth = self.cached_config_auth.get();
        let (config_auth, changed) = nydus_utils::config::get_changed(
            &self.id,
            &nydus_utils::config::Keys::RegistryAuth,
            &last_config_auth,
        );
        if !changed {
            return None;
        }

        self.cached_config_auth
            .set(&last_config_auth, config_auth.clone());

        if config_auth.is_empty() {
            return Some(ConfigAuthUpdate::Clear);
        }

        if let Some(cached_bearer_auth) = self.cached_bearer_auth.load().as_deref() {
            return Some(ConfigAuthUpdate::RefreshBearer(
                cached_bearer_auth.to_owned(),
            ));
        }

        Some(ConfigAuthUpdate::Basic(config_auth))
    }

    fn refresh_cached_auth_from_config(&self, request: &request::Request) {
        match self.detect_config_auth_update() {
            None => {}
            Some(ConfigAuthUpdate::Clear) => self.clear_cached_auth(),
            Some(ConfigAuthUpdate::Basic(config_auth)) => {
                let last_cached_auth = self.cached_auth.get();
                self.cached_auth
                    .set(&last_cached_auth, format!("Basic {}", config_auth));
                self.token_expired_at.store(None);
                self.token_refresh_at.store(None);
                debug!("refreshed basic registry auth after registry_auth config update");
            }
            Some(ConfigAuthUpdate::RefreshBearer(auth)) => match self.get_token(auth, request) {
                Ok(token) => {
                    let last_cached_auth = self.cached_auth.get();
                    self.cached_auth
                        .set(&last_cached_auth, format!("Bearer {}", token.token));
                    debug!("refreshed bearer registry token after registry_auth config update");
                }
                Err(err) => {
                    warn!(
                        "failed to refresh registry token after registry_auth config update: {}",
                        err
                    );
                    self.clear_cached_auth();
                }
            },
        }
    }

    // Request registry authentication server to get bearer token
    fn get_token(
        &self,
        auth: BearerAuth,
        request: &request::Request,
    ) -> RegistryResult<TokenResponse> {
        let http_get = self
            .cached_auth_using_http_get
            .get(&self.host)
            .unwrap_or_default();
        let resp = if http_get {
            self.fetch_token(&auth, request, Method::GET)?
        } else {
            match self.fetch_token(&auth, request, Method::POST) {
                Ok(resp) => resp,
                Err(_) => {
                    warn!("retry http GET method to get auth token");
                    let resp = self.fetch_token(&auth, request, Method::GET)?;
                    // Cache http method for next use.
                    self.cached_auth_using_http_get.set(self.host.clone(), true);
                    resp
                }
            }
        };

        let ret = TokenResponse::from_resp(resp).map_err(|e| {
            RegistryBackendError::Auth(format!("failed to get auth token from registry: {:?}", e))
        })?;

        if let Ok(now_timestamp) = SystemTime::now().duration_since(UNIX_EPOCH) {
            // The jitter is proportional to the lifetime, so it can only be computed here,
            // where the server-reported TTL is in hand.
            let now = now_timestamp.as_secs();
            let expires_at = now.saturating_add(ret.expires_in);
            let refresh_at = token_refresh_at(now, ret.expires_in);
            self.token_expired_at.store(Some(Arc::new(expires_at)));
            self.token_refresh_at.store(Some(Arc::new(refresh_at)));
            debug!(
                "cached bearer auth, expires at {}, proactive refresh at {}",
                expires_at, refresh_at
            );
        }

        // Cache bearer auth for refreshing token.
        self.cached_bearer_auth.store(Some(Arc::new(auth)));

        Ok(ret)
    }

    // Fetches a bearer token from the registry's authentication
    fn fetch_token(
        &self,
        auth: &BearerAuth,
        request: &request::Request,
        method: Method,
    ) -> RegistryResult<request::Response> {
        let mut headers = HeaderMap::new();

        let config_auth = self.get_config_auth();
        if !config_auth.is_empty() {
            // The challenge names the realm, so a registry reached over https could otherwise
            // steer the credentials onto a cleartext connection. Only a registry the operator
            // already put on plain http may send them there.
            let realm_is_https = auth
                .realm
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
            if !realm_is_https && self.scheme.0.load(Ordering::Relaxed) {
                return Err(RegistryBackendError::InsecureTokenRealm(auth.realm.clone()));
            }
            headers.insert(
                HEADER_AUTHORIZATION,
                format!("Basic {}", config_auth).parse().unwrap(),
            );
        }

        let mut query: Option<&[(&str, &str)]> = None;
        let mut body = None;

        let query_params_get;

        match method {
            Method::GET => {
                query_params_get = [
                    ("service", auth.service.as_str()),
                    ("scope", auth.scope.as_str()),
                    ("client_id", REGISTRY_CLIENT_ID),
                ];
                // `service` is optional in the challenge; omit it rather than send it empty.
                let skip = usize::from(auth.service.is_empty());
                query = Some(&query_params_get[skip..]);
            }
            Method::POST => {
                let mut form = HashMap::new();
                if !auth.service.is_empty() {
                    form.insert("service".to_string(), auth.service.clone());
                }
                form.insert("scope".to_string(), auth.scope.clone());
                form.insert("client_id".to_string(), REGISTRY_CLIENT_ID.to_string());
                body = Some(ReqBody::Form(form));
            }
            _ => {
                return Err(RegistryBackendError::Auth(format!(
                    "unsupported registry auth request method {:?}",
                    method
                )));
            }
        }

        // The Dragonfly SDK serves blobs only, so a token never goes through it.
        let mut ctx = BackendContext {
            disable_proxy_sdk: true,
            ..Default::default()
        };
        let token_resp = request
            .call::<&[u8]>(
                method.clone(),
                auth.realm.as_str(),
                query,
                body,
                &mut headers,
                true,
                &mut ctx,
                // A Dragonfly proxy serves blobs, not auth: tokens go direct unless the
                // config says the proxy is the way out.
                !request.auth_via_proxy(),
            )
            .map_err(move |e| {
                RegistryBackendError::Auth(format!(
                    "failed to request registry auth server by {:?} method: {:?}",
                    method, e
                ))
            })?;

        Ok(token_resp)
    }

    fn get_auth_header(&self, auth: Auth, request: &request::Request) -> RegistryResult<String> {
        match auth {
            Auth::Basic(_) => Ok(format!("Basic {}", self.get_config_auth())),
            Auth::Bearer(auth) => {
                let token = self.get_token(auth, request)?;
                Ok(format!("Bearer {}", token.token))
            }
        }
    }

    /// Parse `www-authenticate` response header respond from registry server
    /// The header format like: `Bearer realm="https://auth.my-registry.com/token",service="my-registry.com",scope="repository:test/repo:pull,push"`
    ///
    /// The header is an RFC 7235 challenge list: schemes and parameter names are
    /// case-insensitive, quoted values may contain `,` and `=`, and one header may carry
    /// several challenges, of which a Bearer one with a realm is preferred. `service` is
    /// optional.
    fn parse_auth<'a>(fields: impl IntoIterator<Item = &'a HeaderValue>) -> Option<Auth> {
        // Several header fields form one comma-separated challenge list (RFC 9110 5.3).
        let source = fields
            .into_iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect::<Vec<_>>()
            .join(", ");
        let challenges = parse_challenges(&source);
        let find = |scheme: &str, key: &str| {
            challenges
                .iter()
                .find(|(s, p)| {
                    s.eq_ignore_ascii_case(scheme) && (key.is_empty() || p.contains_key(key))
                })
                .map(|(_, params)| params)
        };

        // A Bearer challenge without a realm (e.g. only `error=`) cannot fetch a token.
        if let Some(params) = find("Bearer", "realm") {
            let realm = params["realm"].clone();
            let service = params.get("service").cloned().unwrap_or_default();
            let scope = params.get("scope").cloned().unwrap_or_else(|| {
                debug!("no scope specified for token auth challenge");
                String::new()
            });
            return Some(Auth::Bearer(BearerAuth {
                realm,
                service,
                scope,
            }));
        }
        find("Basic", "").map(|params| {
            Auth::Basic(BasicAuth {
                realm: params.get("realm").cloned().unwrap_or_default(),
            })
        })
    }

    fn fallback_http(&self) {
        self.scheme.0.store(false, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct First {
    inner: Arc<ArcSwap<Once>>,
}

impl First {
    fn new() -> Self {
        First {
            inner: Arc::new(ArcSwap::new(Arc::new(Once::new()))),
        }
    }

    fn once<F>(&self, f: F)
    where
        F: FnOnce(),
    {
        // A panic inside `call_once` poisons the `Once`, and every later
        // `call_once` on it panics too — one panicking request would
        // permanently wedge the token singleflight for the daemon's
        // lifetime. Catch both cases (the panicking leader and waiters that
        // trip over the poison), renew the cell, and continue without a
        // recorded result: `handle_force` then falls back to a direct call,
        // so the request proceeds merely without the de-stampede.
        let cell = self.inner.load();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cell.call_once(f))).is_err() {
            warn!("registry token singleflight panicked; renewing and continuing un-deduplicated");
            self.renew();
        }
    }

    fn renew(&self) {
        self.inner.store(Arc::new(Once::new()));
    }

    fn handle<F, T>(&self, handle: &mut F) -> Option<BackendResult<T>>
    where
        F: FnMut() -> BackendResult<T>,
    {
        let mut ret = None;
        // Call once twice to ensure the subsequent requests use the new
        // Once instance after renew happens.
        for _ in 0..=1 {
            self.once(|| {
                ret = Some(handle().inspect_err(|_err| {
                    // Replace the Once instance so that we can retry it when
                    // the handle call failed.
                    self.renew();
                }));
            });
            if ret.is_some() {
                break;
            }
        }
        ret
    }

    /// When invoking concurrently, only one of the handle methods will be executed first,
    /// then subsequent handle methods will be allowed to execute concurrently.
    ///
    /// Nydusd uses a registry backend which generates a surge of blob requests without
    /// auth tokens on initial startup, this caused mirror backends (e.g. dragonfly)
    /// to process very slowly. The method implements waiting for the first blob request
    /// to complete before making other blob requests, this ensures the first request
    /// caches a valid registry auth token, and subsequent concurrent blob requests can
    /// reuse the cached token.
    fn handle_force<F, T>(&self, handle: &mut F) -> BackendResult<T>
    where
        F: FnMut() -> BackendResult<T>,
    {
        self.handle(handle).unwrap_or_else(handle)
    }
}

struct RegistryReader {
    blob_id: String,
    request: Arc<request::Request>,
    state: Arc<RegistryState>,
    metrics: Arc<BackendMetrics>,
    first: First,
}

impl RegistryReader {
    /// Request registry server with `authorization` header
    ///
    /// Bearer token authenticate workflow:
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    /// Response: status: 401 Unauthorized
    ///           header: www-authenticate: Bearer realm="https://auth.my-registry.com/token",service="my-registry.com",scope="repository:test/repo:pull,push"
    ///
    /// Request:  POST https://auth.my-registry.com/token
    ///           body: "service=my-registry.com&scope=repository:test/repo:pull,push&grant_type=password&username=x&password=x&client_id=nydus-registry-client"
    /// Response: status: 200 Ok
    ///           body: { "token": "<token>" }
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    ///           header: authorization: Bearer <token>
    /// Response: status: 200 Ok
    ///
    /// Basic authenticate workflow:
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    /// Response: status: 401 Unauthorized
    ///           header: www-authenticate: Basic
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    ///           header: authorization: Basic base64(<username:password>)
    /// Response: status: 200 Ok
    fn request<R: Read + Clone + Send + 'static>(
        &self,
        method: Method,
        url: &str,
        data: Option<ReqBody<R>>,
        mut headers: HeaderMap,
        catch_status: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<request::Response> {
        // Try get authorization header from cache for this request
        let mut last_cached_auth = String::new();
        let cached_auth = self.state.cached_auth.get();
        if !cached_auth.is_empty() {
            last_cached_auth = cached_auth.clone();
            headers.insert(
                HEADER_AUTHORIZATION,
                HeaderValue::from_str(cached_auth.as_str()).unwrap(),
            );
        }

        // For upload request with payload, the auth header should be cached
        // after create_upload(), so we can request registry server directly
        if let Some(data) = data {
            return self
                .request
                .call(
                    method,
                    url,
                    None,
                    Some(data),
                    &mut headers,
                    catch_status,
                    context,
                    false,
                )
                .map_err(request_err_to_registry);
        }

        // Try to request registry server with `authorization` header
        let mut resp = self
            .request
            .call::<&[u8]>(
                method.clone(),
                url,
                None,
                None,
                &mut headers,
                false,
                context,
                false,
            )
            .map_err(request_err_to_registry)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            if headers.contains_key(HEADER_AUTHORIZATION) {
                // If we request registry (harbor server) with expired authorization token,
                // the `www-authenticate: Basic realm="harbor"` in response headers is not expected.
                // Related code in harbor:
                // https://github.com/goharbor/harbor/blob/v2.5.3/src/server/middleware/v2auth/auth.go#L98
                //
                // We can remove the expired authorization token and
                // resend the request to get the correct "www-authenticate" value.
                headers.remove(HEADER_AUTHORIZATION);

                resp = self
                    .request
                    .call::<&[u8]>(
                        method.clone(),
                        url,
                        None,
                        None,
                        &mut headers,
                        false,
                        context,
                        false,
                    )
                    .map_err(request_err_to_registry)?;
            };

            // Get token from registry authorization server
            if let Some(auth) =
                RegistryState::parse_auth(resp.headers().get_all(HEADER_WWW_AUTHENTICATE))
            {
                let auth_header = self.state.get_auth_header(auth, &self.request)?;

                headers.insert(
                    HEADER_AUTHORIZATION,
                    HeaderValue::from_str(auth_header.as_str()).unwrap(),
                );

                // Try to request registry server with `authorization` header again
                let resp = self
                    .request
                    .call(
                        method,
                        url,
                        None,
                        data,
                        &mut headers,
                        catch_status,
                        context,
                        false,
                    )
                    .map_err(request_err_to_registry)?;

                let status = resp.status();
                if is_success_status(status) {
                    // Cache authorization header for next request
                    self.state.cached_auth.set(&last_cached_auth, auth_header)
                }
                return respond(resp, catch_status);
            }
        }

        respond(resp, catch_status)
    }

    /// Read data from registry server
    ///
    /// Step:
    ///
    /// Request:  GET /blobs/sha256:<blob_id>
    /// Response: status: 307 Temporary Redirect
    ///           header: location: https://raw-blob-storage-host.com/signature=x
    ///
    /// Request:  GET https://raw-blob-storage-host.com/signature=x
    /// Response: status: 200 Ok / 403 Forbidden
    /// If responding 403, we need to repeat step one
    fn _try_read(
        &self,
        buf: &mut [u8],
        offset: u64,
        allow_retry: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<usize> {
        // Mutable because the HTTP fallback below re-resolves it: a relative
        // `Location` is joined against this, so it must be the URL the response
        // actually came from, not the one the first attempt failed on.
        let path = format!("/blobs/sha256:{}", self.blob_id);
        let mut url = self
            .state
            .url(path.as_str(), &[])
            .map_err(|e| RegistryBackendError::Url(path, e))?;
        let mut headers = HeaderMap::new();
        let end_at = offset + buf.len() as u64 - 1;
        let range = format!("bytes={}-{}", offset, end_at);
        headers.insert("Range", range.parse().unwrap());

        // The second pass must ask the registry: a link another reader cached meanwhile may be
        // dead too, and its 404 would fail the read as the registry's own answer.
        let cached_redirect = self
            .state
            .cached_redirect
            .get(&self.blob_id)
            .filter(|_| allow_retry);

        if let Some(cached_redirect) = cached_redirect {
            // Hot path: the cached redirect is the final blob URL, so stream the
            // body straight into `buf` instead of buffering the whole blob first.
            let res = self
                .request
                .call_stream_status(
                    Method::GET,
                    cached_redirect.as_str(),
                    None,
                    &mut headers,
                    context,
                    false,
                    buf,
                )
                .map_err(request_err_to_registry);

            // A presigned link that expired or was revoked is answered with 401/403 (and
            // 400/404/410 by some stores), and a link to a store that is gone does not
            // connect. Resolve the redirect again through the registry, once. Anything else
            // (429, 416, a timeout, a proxy's verdict) says nothing about the link and is
            // left to retry_op.
            let dead = match &res {
                Ok((status, _, _)) => is_dead_link_status(*status).then(|| status.to_string()),
                Err(e @ RegistryBackendError::Request(ConnectionError::Common(_))) => {
                    Some(e.to_string())
                }
                Err(_) => None,
            };
            if let Some(reason) = dead {
                warn!(
                    "The redirected link has expired: {}, {}, will retry read",
                    redact_url(&cached_redirect),
                    reason
                );
                self.state.cached_redirect.remove(&self.blob_id);
                // Try read again only once
                return self._try_read(buf, offset, false, context);
            }
            let (status, content_range, written) = res?;
            check_range_status(status, content_range.as_ref(), offset, &range)
                .map_err(RegistryBackendError::Request)?;
            return Ok(written);
        }

        // No cached redirect: resolve the registry GET first. A 307 carries an
        // empty body (only the `location` header matters) and a direct 200 is the
        // uncommon non-redirecting case, so buffering this response is cheap.
        let mut resp = match self.request::<&[u8]>(
            Method::GET,
            url.as_str(),
            None,
            headers.clone(),
            false,
            context,
        ) {
            Ok(res) => res,
            Err(RegistryBackendError::Request(ConnectionError::Common(e)))
                if self.state.needs_fallback_http(&e) =>
            {
                self.state.fallback_http();
                // Reassign, never shadow: the redirect handling below joins a
                // relative `Location` against `url`, and a scheme-shadowed copy
                // that dies at the end of this arm would leave it resolving
                // against the https URL whose TLS handshake just failed.
                let path = format!("/blobs/sha256:{}", self.blob_id);
                url = self
                    .state
                    .url(path.as_str(), &[])
                    .map_err(|e| RegistryBackendError::Url(path, e))?;
                self.request::<&[u8]>(
                    Method::GET,
                    url.as_str(),
                    None,
                    headers.clone(),
                    false,
                    context,
                )?
            }
            Err(RegistryBackendError::Request(ConnectionError::Common(e))) => {
                if e.to_string().contains("self signed certificate") {
                    warn!("try to enable \"skip_verify: true\" option");
                }
                return Err(RegistryBackendError::Request(ConnectionError::Common(e)));
            }
            Err(e) => {
                return Err(e);
            }
        };
        let status = resp.status();
        let need_redirect =
            status >= StatusCode::MULTIPLE_CHOICES && status < StatusCode::BAD_REQUEST;

        // Handle redirect request and cache redirect url
        if need_redirect {
            if let Some(location) = resp.headers().get("location") {
                // A `Location` may be relative (RFC 7231 allows a relative-ref, and
                // registries behind a path-rewriting proxy do emit one), so resolve it
                // against the request URL instead of parsing it as absolute. `Url::join`
                // returns an absolute Location unchanged, so this covers both forms.
                let location = location.to_str().map_err(|e| {
                    RegistryBackendError::Common(format!("invalid Location header, {}", e))
                })?;
                let mut location = Url::parse(url.as_str())
                    .and_then(|base| base.join(location))
                    .map_err(|e| RegistryBackendError::Url(redact_url(location), e))?;
                // Note: Some P2P proxy server supports only scheme specified origin blob server,
                // so we need change scheme to `blob_url_scheme` here
                if !self.state.blob_url_scheme.is_empty() {
                    location
                        .set_scheme(&self.state.blob_url_scheme)
                        .map_err(|_| {
                            RegistryBackendError::Scheme(self.state.blob_url_scheme.clone())
                        })?;
                }
                if !self.state.blob_redirected_host.is_empty() {
                    location
                        .set_host(Some(self.state.blob_redirected_host.as_str()))
                        .map_err(|e| {
                            error!(
                                "Failed to set blob redirected host to {}: {:?}",
                                self.state.blob_redirected_host.as_str(),
                                e
                            );
                            RegistryBackendError::Url(redact_url(location.as_str()), e)
                        })?;
                    debug!("New redirected location {:?}", location.host_str());
                }

                // Stream the blob from the redirect target, then cache the URL so
                // subsequent reads take the hot path above.
                let (rstatus, content_range, written) = self
                    .request
                    .call_stream_status(
                        Method::GET,
                        location.as_str(),
                        None,
                        &mut headers,
                        context,
                        false,
                        buf,
                    )
                    .map_err(request_err_to_registry)?;
                check_range_status(rstatus, content_range.as_ref(), offset, &range)
                    .map_err(RegistryBackendError::Request)?;
                trace!(
                    "redirect cache for blob={}, status={}",
                    self.blob_id, status
                );
                self.state
                    .cached_redirect
                    .set(self.blob_id.clone(), location.as_str().to_string());
                return Ok(written);
            }
            // `need_redirect` but no `location` header: rejected below as a non-range status.
        } else {
            resp = respond(resp, true)?;
        }

        let status = resp.status();
        check_range_status(status, resp.headers().get(CONTENT_RANGE), offset, &range)
            .map_err(RegistryBackendError::Request)?;
        resp.copy_to(buf)
            .map_err(|e| {
                RegistryBackendError::Transport(std::io::Error::other(format!(
                    "HTTP {status} response to Range {range}; copying blob body failed: {e}"
                )))
            })
            .map(|size| size as usize)
    }

    /// Start a streaming read from the blob at the given offset.
    ///
    /// When `offset` is 0, the request is sent WITHOUT a Range header, causing
    /// Dragonfly dfdaemon to download and cache the entire blob. When `offset > 0`,
    /// an open-ended Range header (`bytes=offset-`) is used.
    fn _stream_read(
        &self,
        offset: u64,
        allow_retry: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<Box<dyn Read + Send>> {
        let url = format!("/blobs/sha256:{}", self.blob_id);
        let url = self
            .state
            .url(url.as_str(), &[])
            .map_err(|e| RegistryBackendError::Url(url, e))?;
        let mut headers = HeaderMap::new();

        // Only add Range header if offset > 0 (open-ended range to stream from offset).
        // When offset == 0: NO Range header — dfdaemon downloads full blob and caches it.
        let range = format!("bytes={}-", offset);
        if offset > 0 {
            headers.insert("Range", range.parse().unwrap());
        }

        let resp = self.request::<&[u8]>(
            Method::GET,
            url.as_str(),
            None,
            headers,
            allow_retry,
            context,
        )?;

        check_range_status(
            resp.status(),
            resp.headers().get(CONTENT_RANGE),
            offset,
            &range,
        )
        .map_err(RegistryBackendError::Request)?;

        Ok(resp.reader())
    }
}

impl BlobReader for RegistryReader {
    fn blob_size(&self) -> BackendResult<u64> {
        self.first.handle_force(&mut || -> BackendResult<u64> {
            let url = format!("/blobs/sha256:{}", self.blob_id);
            let url = self
                .state
                .url(&url, &[])
                .map_err(|e| RegistryBackendError::Url(url, e))?;

            let mut ctx = BackendContext::default();
            let resp = match self.request::<&[u8]>(
                Method::HEAD,
                url.as_str(),
                None,
                HeaderMap::new(),
                true,
                &mut ctx,
            ) {
                Ok(res) => res,
                Err(RegistryBackendError::Request(ConnectionError::Common(e)))
                    if self.state.needs_fallback_http(&e) =>
                {
                    self.state.fallback_http();
                    let url = format!("/blobs/sha256:{}", self.blob_id);
                    let url = self
                        .state
                        .url(&url, &[])
                        .map_err(|e| RegistryBackendError::Url(url, e))?;
                    self.request::<&[u8]>(
                        Method::HEAD,
                        url.as_str(),
                        None,
                        HeaderMap::new(),
                        true,
                        &mut ctx,
                    )?
                }
                Err(e) => {
                    return Err(BackendError::from(e));
                }
            };
            let content_length = resp.headers().get(CONTENT_LENGTH).ok_or_else(|| {
                RegistryBackendError::Common("invalid content length".to_string())
            })?;

            Ok(content_length
                .to_str()
                .map_err(|err| {
                    RegistryBackendError::Common(format!("invalid content length: {:?}", err))
                })?
                .parse::<u64>()
                .map_err(|err| {
                    RegistryBackendError::Common(format!("invalid content length: {:?}", err))
                })?)
        })
    }

    fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        self.try_read_ctx(buf, offset, None)
    }

    fn try_read_ctx(
        &self,
        buf: &mut [u8],
        offset: u64,
        ctx: Option<&mut BackendContext>,
    ) -> BackendResult<usize> {
        let mut default_ctx = BackendContext::default();
        let ctx = ctx.unwrap_or(&mut default_ctx);
        self.first.handle_force(&mut || -> BackendResult<usize> {
            self._try_read(buf, offset, true, ctx)
                .map_err(BackendError::from)
        })
    }

    fn try_stream_read(
        &self,
        offset: u64,
        ctx: Option<&mut BackendContext>,
    ) -> BackendResult<Box<dyn Read + Send>> {
        let mut default_ctx = BackendContext::default();
        let ctx = ctx.unwrap_or(&mut default_ctx);
        self.first
            .handle_force(&mut || -> BackendResult<Box<dyn Read + Send>> {
                self._stream_read(offset, true, ctx)
                    .map_err(BackendError::from)
            })
    }

    fn metrics(&self) -> &BackendMetrics {
        &self.metrics
    }

    fn retry_limit(&self) -> u8 {
        self.state.retry_limit
    }
}

/// Storage backend based on image registry.
pub struct Registry {
    request: Arc<request::Request>,
    state: Arc<RegistryState>,
    metrics: Arc<BackendMetrics>,
    first: First,
}

impl Registry {
    pub fn new(config: &RegistryConfig, id: Option<&str>) -> BackendResult<Registry> {
        let id = id.ok_or_else(|| {
            RegistryBackendError::Config("Registry backend requires id".to_string())
        })?;
        let con_config: ConnectionConfig = config.clone().into();

        let retry_limit = con_config.retry_limit;
        let proxy_config = con_config.proxy.clone();
        let connection = Connection::new(&con_config).map_err(BackendError::Connection)?;
        let request = request::Request::new(connection, proxy_config, false, id);
        let auth = trim(config.auth.as_ref().map(|s| s.expose().to_string()));
        let registry_token = trim(
            config
                .registry_token
                .as_ref()
                .map(|s| s.expose().to_string()),
        );
        Self::validate_authorization_info(&auth)?;
        let cached_auth = if let Some(registry_token) = registry_token {
            // Store the registry bearer token to cached_auth, prefer to
            // use the token stored in cached_auth to request registry.
            Cache::new(format!("Bearer {}", registry_token))
        } else {
            Cache::new(String::new())
        };

        let scheme = if !config.scheme.is_empty() && config.scheme == "http" {
            Scheme::new(false)
        } else {
            Scheme::new(true)
        };

        let state = Arc::new(RegistryState {
            id: id.to_owned(),
            scheme,
            host: config.host.clone(),
            repo: config.repo.clone(),
            cached_auth,
            cached_config_auth: Cache::new(auth.clone().unwrap_or_default()),
            retry_limit,
            skip_verify: config.skip_verify,
            blob_url_scheme: config.blob_url_scheme.clone(),
            blob_redirected_host: config.blob_redirected_host.clone(),
            cached_auth_using_http_get: HashCache::new(),
            cached_redirect: HashCache::new(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        });
        state.set_config_auth(auth);

        let registry = Registry {
            request,
            state,
            metrics: BackendMetrics::new(id, "registry"),
            first: First::new(),
        };

        registry.start_refresh_token_thread();
        info!("Refresh token thread started.");

        Ok(registry)
    }

    fn validate_authorization_info(auth: &Option<String>) -> RegistryResult<()> {
        if let Some(auth) = &auth {
            let auth: Vec<u8> = base64::engine::general_purpose::STANDARD
                .decode(auth.as_bytes())
                .map_err(|e| {
                    RegistryBackendError::Config(format!(
                        "Invalid base64 encoded registry auth config: {:?}",
                        e
                    ))
                })?;
            let auth = std::str::from_utf8(&auth).map_err(|e| {
                RegistryBackendError::Config(format!(
                    "Invalid utf-8 encoded registry auth config: {:?}",
                    e
                ))
            })?;
            let auth: Vec<&str> = auth.splitn(2, ':').collect();
            if auth.len() < 2 {
                return Err(RegistryBackendError::Config(
                    "Invalid registry auth config".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn start_refresh_token_thread(&self) {
        let request = self.request.clone();
        let state = self.state.clone();
        thread::spawn(move || {
            // Exponential backoff on refresh failure: without it, a registry
            // or token-service outage has every node re-attempting (and
            // error-logging) once per poll tick, and the whole fleet hammers
            // the recovering service in lockstep. Doubling the wait per
            // consecutive failure spreads the retries; in-band requests still
            // refresh tokens on 401 regardless.
            const MAX_BACKOFF_TICKS: u64 =
                REGISTRY_TOKEN_REFRESH_BACKOFF_MAX / REGISTRY_CONFIG_POLL_INTERVAL;
            let mut failure_streak: u32 = 0;
            let mut backoff_ticks_left: u64 = 0;
            loop {
                // Check for config auth changes every tick.
                state.refresh_cached_auth_from_config(&request);

                if backoff_ticks_left > 0 {
                    backoff_ticks_left -= 1;
                } else if let Ok(now_timestamp) = SystemTime::now().duration_since(UNIX_EPOCH)
                    && let Some(token_refresh_at) = state.token_refresh_at.load().as_deref()
                {
                    // The jittered instant was computed when the token was issued, from
                    // its actual lifetime — see `token_refresh_at`.
                    if now_timestamp.as_secs() >= *token_refresh_at
                        && let Some(cached_bearer_auth) = state.cached_bearer_auth.load().as_deref()
                    {
                        match state.get_token(cached_bearer_auth.to_owned(), &request) {
                            Ok(token) => {
                                let new_cached_auth = format!("Bearer {}", token.token);
                                debug!("[refresh_token_thread] registry token has been refreshed");
                                state
                                    .cached_auth
                                    .set(&state.cached_auth.get(), new_cached_auth);
                                failure_streak = 0;
                            }
                            Err(e) => {
                                failure_streak = failure_streak.saturating_add(1);
                                backoff_ticks_left =
                                    (1u64 << failure_streak.min(7)).min(MAX_BACKOFF_TICKS);
                                error!(
                                    "[refresh_token_thread] failed to refresh registry token \
                                     (attempt {}): {}; backing off for {} poll tick(s)",
                                    failure_streak, e, backoff_ticks_left
                                );
                            }
                        }
                    }
                }

                if request.is_shutdown() {
                    break;
                }
                thread::sleep(Duration::from_secs(REGISTRY_CONFIG_POLL_INTERVAL));
                if request.is_shutdown() {
                    break;
                }
            }
        });
    }
}

impl BlobBackend for Registry {
    fn shutdown(&self) {
        self.request.shutdown();
    }

    fn metrics(&self) -> &BackendMetrics {
        &self.metrics
    }

    fn get_reader(&self, blob_id: &str) -> BackendResult<Arc<dyn BlobReader>> {
        Ok(Arc::new(RegistryReader {
            blob_id: blob_id.to_owned(),
            state: self.state.clone(),
            request: self.request.clone(),
            metrics: self.metrics.clone(),
            first: self.first.clone(),
        }))
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.metrics.release();
    }
}

fn trim(value: Option<String>) -> Option<String> {
    if let Some(val) = value.as_ref() {
        let trimmed_val = val.trim();
        if trimmed_val.is_empty() {
            None
        } else if trimmed_val.len() == val.len() {
            value
        } else {
            Some(trimmed_val.to_string())
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_api::ProxyConfig;
    use serde_json::json;
    use std::error::Error as StdError;
    use std::fmt::{Display, Formatter};

    #[cfg(feature = "backend-registry")]
    use http;

    #[derive(Debug)]
    struct NestedErr {
        msg: &'static str,
        source: Option<Box<dyn StdError + Send + Sync>>,
    }

    impl Display for NestedErr {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.msg)
        }
    }

    impl StdError for NestedErr {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.source
                .as_ref()
                .map(|source| &**source as &(dyn StdError + 'static))
        }
    }

    fn create_state(use_https: bool) -> RegistryState {
        create_state_with_skip_verify(use_https, false)
    }

    fn create_state_with_skip_verify(use_https: bool, skip_verify: bool) -> RegistryState {
        RegistryState {
            id: String::from("/"),
            scheme: Scheme::new(use_https),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_limit: 5,
            skip_verify,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        }
    }

    fn nested_error(msg: &'static str) -> NestedErr {
        NestedErr {
            msg: "outer",
            source: Some(Box::new(NestedErr {
                msg: "middle",
                source: Some(Box::new(NestedErr { msg, source: None })),
            })),
        }
    }

    #[test]
    fn test_string_cache() {
        let cache = Cache::new("test".to_owned());

        assert_eq!(cache.get(), "test");

        cache.set("test", "test1".to_owned());
        assert_eq!(cache.get(), "test1");
        cache.set("test1", "test1".to_owned());
        assert_eq!(cache.get(), "test1");
    }

    #[test]
    fn test_hash_cache() {
        let cache = HashCache::new();

        assert_eq!(cache.get("test"), None);
        cache.set("test".to_owned(), "test".to_owned());
        assert_eq!(cache.get("test"), Some("test".to_owned()));
        cache.set("test".to_owned(), "test1".to_owned());
        assert_eq!(cache.get("test"), Some("test1".to_owned()));
        cache.remove("test");
        assert_eq!(cache.get("test"), None);
    }

    #[test]
    fn test_no_fallback_http_by_default() {
        // With skip_verify=false (default), never fall back to http.
        let state = create_state(true);
        assert_eq!(state.scheme.to_string(), "https");
        assert!(!state.needs_fallback_http(&nested_error("wrong version number")));
        assert!(!state.needs_fallback_http(&nested_error("SSL routines")));
    }

    #[test]
    fn test_scheme_and_fallback_http() {
        // With skip_verify=true and https, TLS errors trigger fallback.
        let state = create_state_with_skip_verify(true, true);
        assert_eq!(state.scheme.to_string(), "https");
        assert!(state.needs_fallback_http(&nested_error("wrong version number")));
        assert!(state.needs_fallback_http(&nested_error("SSL routines")));
        assert!(!state.needs_fallback_http(&nested_error("permission denied")));

        // With skip_verify=true and http, no fallback needed (already http).
        let state = create_state_with_skip_verify(false, true);
        assert_eq!(state.scheme.to_string(), "http");
        assert!(!state.needs_fallback_http(&nested_error("wrong version number")));
    }

    #[test]
    fn test_validate_authorization_info() {
        assert!(Registry::validate_authorization_info(&None).is_ok());

        let valid = Some(base64::engine::general_purpose::STANDARD.encode("user:pass"));
        assert!(Registry::validate_authorization_info(&valid).is_ok());

        let invalid_base64 = Some("%%%".to_string());
        assert!(Registry::validate_authorization_info(&invalid_base64).is_err());

        let invalid_utf8 = Some(base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe]));
        assert!(Registry::validate_authorization_info(&invalid_utf8).is_err());

        let missing_colon = Some(base64::engine::general_purpose::STANDARD.encode("useronly"));
        assert!(Registry::validate_authorization_info(&missing_colon).is_err());
    }

    #[test]
    fn test_detect_config_auth_update_basic() {
        let id = "/test-detect-config-auth-update-basic";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_limit: 5,
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        nydus_utils::config::set(
            id,
            &nydus_utils::config::Keys::RegistryAuth,
            "dGVzdDp0ZXN0".to_string(),
        );

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::Basic(auth)) => assert_eq!(auth, "dGVzdDp0ZXN0"),
            _ => panic!("unexpected config auth update result"),
        }
        assert!(state.detect_config_auth_update().is_none());

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
    }

    #[test]
    fn test_detect_config_auth_update_clear_and_refresh_bearer() {
        let id = "/test-detect-config-auth-update-refresh-bearer";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_limit: 5,
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Cache::new("old-auth".to_string()),
            cached_redirect: Default::default(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(Some(Arc::new(BearerAuth {
                realm: "https://auth.example.com/token".to_string(),
                service: "example.com".to_string(),
                scope: "repository:library/test:pull".to_string(),
            }))),
        };

        nydus_utils::config::set(
            id,
            &nydus_utils::config::Keys::RegistryAuth,
            "bmV3LWF1dGg=".to_string(),
        );

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::RefreshBearer(auth)) => {
                assert_eq!(auth.realm, "https://auth.example.com/token");
                assert_eq!(auth.service, "example.com");
                assert_eq!(auth.scope, "repository:library/test:pull");
            }
            _ => panic!("unexpected config auth update result"),
        }

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::Clear) => {}
            _ => panic!("unexpected config auth clear result"),
        }
    }

    #[test]
    fn test_state_url() {
        let state = RegistryState {
            id: String::from("/"),
            scheme: Scheme::new(false),
            host: "alibaba-inc.com".to_string(),
            repo: "nydus".to_string(),
            retry_limit: 5,
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "oss.alibaba-inc.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        assert_eq!(
            state.url("image", &["blabla"]).unwrap(),
            "http://alibaba-inc.com/v2/nydusimage?blabla".to_owned()
        );
        assert_eq!(
            state.url("image", &[]).unwrap(),
            "http://alibaba-inc.com/v2/nydusimage".to_owned()
        );
    }

    #[test]
    fn test_parse_auth() {
        let str = "Bearer realm=\"https://auth.my-registry.com/token\",service=\"my-registry.com\",scope=\"repository:test/repo:pull,push\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth([&header]).unwrap();
        match auth {
            Auth::Bearer(auth) => {
                assert_eq!(&auth.realm, "https://auth.my-registry.com/token");
                assert_eq!(&auth.service, "my-registry.com");
                assert_eq!(&auth.scope, "repository:test/repo:pull,push");
            }
            _ => panic!("failed to parse `Bearer` authentication header"),
        }

        // No scope is accetpable
        let str = "Bearer realm=\"https://auth.my-registry.com/token\",service=\"my-registry.com\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth([&header]).unwrap();
        match auth {
            Auth::Bearer(auth) => {
                assert_eq!(&auth.realm, "https://auth.my-registry.com/token");
                assert_eq!(&auth.service, "my-registry.com");
                assert_eq!(&auth.scope, "");
            }
            _ => panic!("failed to parse `Bearer` authentication header without scope"),
        }

        let str = "Basic realm=\"https://auth.my-registry.com/token\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth([&header]).unwrap();
        match auth {
            Auth::Basic(auth) => assert_eq!(&auth.realm, "https://auth.my-registry.com/token"),
            _ => panic!("failed to parse `Basic` authentication header"),
        }

        let str = "Base realm=\"https://auth.my-registry.com/token\"";
        let header = HeaderValue::from_str(str).unwrap();
        assert!(RegistryState::parse_auth([&header]).is_none());

        // A malformed parameter is skipped; the bare scheme still selects Basic.
        let header = HeaderValue::from_static("Basic realm");
        assert!(matches!(
            RegistryState::parse_auth([&header]),
            Some(Auth::Basic(b)) if b.realm.is_empty()
        ));

        let header = HeaderValue::from_static("");
        assert!(RegistryState::parse_auth([&header]).is_none());

        // `service` is optional.
        let header = HeaderValue::from_static(
            "Bearer realm=\"https://auth.my-registry.com/token\",scope=\"repository:test/repo:pull\"",
        );
        assert!(matches!(
            RegistryState::parse_auth([&header]),
            Some(Auth::Bearer(b)) if b.service.is_empty() && b.scope == "repository:test/repo:pull"
        ));

        let header = HeaderValue::from_static(
            "Bearer service=\"my-registry.com\",scope=\"repository:test/repo:pull\"",
        );
        assert!(RegistryState::parse_auth([&header]).is_none());

        let header = HeaderValue::from_static("Basic realm=\"harbor\"");
        let auth = RegistryState::parse_auth([&header]).unwrap();
        match auth {
            Auth::Basic(auth) => assert_eq!(&auth.realm, "harbor"),
            _ => panic!("failed to parse `Basic` authentication header with explicit realm"),
        }
    }

    #[test]
    fn test_trim() {
        assert_eq!(trim(None), None);
        assert_eq!(trim(Some("".to_owned())), None);
        assert_eq!(trim(Some("    ".to_owned())), None);
        assert_eq!(trim(Some("  test  ".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("test  ".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("  test".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("  te st  ".to_owned())), Some("te st".to_owned()));
        assert_eq!(trim(Some("te st".to_owned())), Some("te st".to_owned()));
    }

    #[test]
    #[allow(clippy::redundant_clone)]
    fn test_first_basically() {
        let first = First::new();
        let mut val = 0;
        first.once(|| {
            val += 1;
        });
        assert_eq!(val, 1);

        first.clone().once(|| {
            val += 1;
        });
        assert_eq!(val, 1);

        first.renew();
        first.clone().once(|| {
            val += 1;
        });
        assert_eq!(val, 2);
    }

    #[test]
    fn test_first_concurrently() {
        let val = Arc::new(ArcSwap::new(Arc::new(0)));
        let first = First::new();

        let mut handlers = Vec::new();
        for _ in 0..100 {
            let val_cloned = val.clone();
            let first_cloned = first.clone();
            handlers.push(std::thread::spawn(move || {
                let _ = first_cloned.handle(&mut || -> BackendResult<()> {
                    let val = val_cloned.load();
                    let ret = if *val.as_ref() == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        Err(BackendError::Registry(RegistryBackendError::Common(
                            String::from("network error"),
                        )))
                    } else {
                        Ok(())
                    };
                    val_cloned.store(Arc::new(val.as_ref() + 1));
                    ret
                });
            }));
        }

        for handler in handlers {
            handler.join().unwrap();
        }

        assert_eq!(*val.load().as_ref(), 2);
    }

    #[test]
    fn test_token_response_from_resp() {
        // Case 1: Response contains "token"
        let json_with_token = json!({
            "token": "test_token_value",
            "expires_in": 3600
        });
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body(json_with_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_token_value");
        assert_eq!(result.expires_in, 3600);

        // Case 2: Response contains "access_token"
        let json_with_access_token = json!({
            "access_token": "test_access_token_value",
            "expires_in": 7200
        });
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body(json_with_access_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_access_token_value");
        assert_eq!(result.expires_in, 7200);

        // Case 3: Default expiration time when "expires_in" is missing
        let json_with_default_expiration = json!({
            "token": "default_expiration_token"
        });
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body(json_with_default_expiration.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "default_expiration_token");
        assert_eq!(result.expires_in, REGISTRY_DEFAULT_TOKEN_EXPIRATION);

        // Case 4: Response contains both token and access_token
        let json_with_both_tokens = json!({
            "token": "test_token_value",
            "access_token": "test_access_token_value",
        });
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body(json_with_both_tokens.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_token_value");

        // Case 5: Response contains no token
        let json_with_no_token = json!({});
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body(json_with_no_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response);
        assert!(result.is_err());
    }

    #[test]
    fn test_registry_error_display() {
        let err = RegistryBackendError::Common("something went wrong".to_string());
        assert!(
            err.to_string()
                .contains("failed to access blob from registry")
        );
        assert!(err.to_string().contains("something went wrong"));

        let pe = url::Url::parse("::not-a-url").unwrap_err();
        let err = RegistryBackendError::Url("::not-a-url".to_string(), pe);
        assert!(err.to_string().contains("failed to parse URL"));
        assert!(err.to_string().contains("::not-a-url"));

        let err = RegistryBackendError::Request(ConnectionError::ErrorWithMsg(
            "connection refused".to_string(),
        ));
        assert!(err.to_string().contains("failed to issue request"));
        assert!(err.to_string().contains("connection refused"));

        let err = RegistryBackendError::Scheme("ftp".to_string());
        assert!(err.to_string().contains("invalid scheme"));
        assert!(err.to_string().contains("ftp"));

        let io_err = std::io::Error::other("transport failure");
        let err = RegistryBackendError::Transport(io_err);
        assert!(err.to_string().contains("network transport error"));
        assert!(err.to_string().contains("transport failure"));
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_registry_error_proxy_display() {
        let proxy_err = request::RequestError::Common("proxy unreachable".to_string());
        let err = RegistryBackendError::Proxy(proxy_err);
        let s = err.to_string();
        assert!(s.contains("proxy"), "expected 'proxy' in '{}' ", s);
    }

    #[test]
    fn test_registry_error_into_backend_error() {
        // RegistryBackendError::Common → BackendError::Registry
        let err: BackendError = RegistryBackendError::Common("test".to_string()).into();
        assert!(
            matches!(err, BackendError::Registry(RegistryBackendError::Common(_))),
            "expected BackendError::Registry, got: {:?}",
            err
        );

        // RegistryBackendError::Request → BackendError::Registry
        let err: BackendError =
            RegistryBackendError::Request(ConnectionError::ErrorWithMsg("msg".to_string())).into();
        assert!(
            matches!(
                err,
                BackendError::Registry(RegistryBackendError::Request(_))
            ),
            "expected BackendError::Registry(Request), got: {:?}",
            err
        );
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_registry_error_proxy_into_backend_error() {
        // RegistryBackendError::Proxy → BackendError::Request (so retry_op checks work)
        let proxy_req_err = request::RequestError::Common("proxy error".to_string());
        let err: BackendError = RegistryBackendError::Proxy(proxy_req_err).into();
        assert!(
            matches!(err, BackendError::Request(_)),
            "expected BackendError::Request for proxy error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_request_err_to_registry_connection() {
        // RequestError::Connection → RegistryBackendError::Request preserving inner ConnectionError
        let ce = ConnectionError::ErrorWithMsg("conn failed".to_string());
        let result = request_err_to_registry(request::RequestError::Connection(ce));
        match result {
            RegistryBackendError::Request(ConnectionError::ErrorWithMsg(msg)) => {
                assert_eq!(msg, "conn failed");
            }
            other => panic!(
                "expected RegistryBackendError::Request(ErrorWithMsg), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_request_err_to_registry_common() {
        // RequestError::Common → RegistryBackendError::Request(ErrorWithMsg) containing Debug repr
        let result =
            request_err_to_registry(request::RequestError::Common("unknown error".to_string()));
        match result {
            RegistryBackendError::Request(ConnectionError::ErrorWithMsg(msg)) => {
                // The Debug repr of RequestError::Common("unknown error") is embedded
                assert!(
                    msg.contains("unknown error"),
                    "expected debug repr in message, got: {}",
                    msg
                );
            }
            other => panic!(
                "expected RegistryBackendError::Request(ErrorWithMsg), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_respond_returns_ok_when_status_check_disabled() {
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .status(StatusCode::UNAUTHORIZED)
                .body("denied".to_string())
                .unwrap(),
        ));

        let result = respond(response, false).unwrap();

        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_respond_returns_ok_for_success_status() {
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .status(StatusCode::OK)
                .body("ok".to_string())
                .unwrap(),
        ));

        let result = respond(response, true).unwrap();

        assert_eq!(result.status(), StatusCode::OK);
    }

    #[test]
    fn test_respond_returns_request_error_for_failure_status() {
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body("rate limited".to_string())
                .unwrap(),
        ));

        let result = respond(response, true);

        assert!(matches!(
            result,
            Err(RegistryBackendError::Request(ConnectionError::ErrorWithMsg(msg)))
                if msg == "rate limited"
        ));
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_request_err_to_registry_proxy() {
        use crate::backend::proxy::ProxyError;
        // RequestError::Proxy → RegistryBackendError::Proxy preserving the original error
        let proxy_err = request::RequestError::Proxy(ProxyError::Common("proxy down".to_string()));
        let result = request_err_to_registry(proxy_err);
        assert!(
            matches!(result, RegistryBackendError::Proxy(_)),
            "expected RegistryBackendError::Proxy, got {:?}",
            result
        );
    }

    #[test]
    fn test_first_handle_force_success() {
        let first = First::new();
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Ok(42)
        });
        assert_eq!(result.unwrap(), 42);
        assert_eq!(call_count, 1);
    }

    #[test]
    fn test_first_handle_force_failure() {
        let first = First::new();
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Err(BackendError::Registry(RegistryBackendError::Common(
                "forced fail".to_string(),
            )))
        });
        assert!(result.is_err());
        // The Once fires the closure once; on error it renews, then handle returns
        // Some(Err) and unwrap_or_else doesn't call the closure again.
        assert_eq!(call_count, 1);
    }

    #[test]
    fn test_first_handle_force_always_executes() {
        // Fire the Once successfully so subsequent handle() calls return None.
        let first = First::new();
        first.once(|| {});

        // handle() would return None; handle_force falls back to calling the fn directly.
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Ok(99)
        });
        assert_eq!(result.unwrap(), 99);
        assert_eq!(
            call_count, 1,
            "handle_force must always execute the closure"
        );
    }

    #[test]
    fn test_registry_state_fallback_http() {
        let state = create_state(true);
        assert_eq!(state.scheme.to_string(), "https");
        state.fallback_http();
        assert_eq!(state.scheme.to_string(), "http");

        // Calling again on already-http state is idempotent.
        state.fallback_http();
        assert_eq!(state.scheme.to_string(), "http");
    }

    #[test]
    fn test_get_and_set_config_auth() {
        let id = "/test-get-set-config-auth";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_limit: 5,
            skip_verify: false,
            blob_url_scheme: String::new(),
            blob_redirected_host: String::new(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_expired_at: ArcSwapOption::new(None),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        // Initially empty
        assert_eq!(state.get_config_auth(), "");

        // Set a value
        state.set_config_auth(Some("dGVzdDpwYXNz".to_string()));
        assert_eq!(state.get_config_auth(), "dGVzdDpwYXNz");

        // set_config_auth(None) is a no-op
        state.set_config_auth(None);
        assert_eq!(state.get_config_auth(), "dGVzdDpwYXNz");

        // Overwrite
        state.set_config_auth(Some("bmV3OnZhbHVl".to_string()));
        assert_eq!(state.get_config_auth(), "bmV3OnZhbHVl");

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
    }

    #[test]
    fn test_needs_fallback_http_connection_refused() {
        let state = create_state_with_skip_verify(true, true);
        assert!(state.needs_fallback_http(&nested_error("connection refused")));
    }

    #[test]
    fn test_needs_fallback_http_non_tls_error_no_fallback() {
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&nested_error("timeout")));
        assert!(!state.needs_fallback_http(&nested_error("dns resolution failed")));
    }

    #[test]
    fn test_needs_fallback_http_single_level_error() {
        // Error with only one level of nesting (no source.source) returns false
        let err = NestedErr {
            msg: "wrong version number",
            source: Some(Box::new(NestedErr {
                msg: "no inner source",
                source: None,
            })),
        };
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&err));
    }

    #[test]
    fn test_needs_fallback_http_no_source() {
        let err = NestedErr {
            msg: "no source at all",
            source: None,
        };
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&err));
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    fn test_respond_catch_status_disabled_passes_error_status() {
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body("server error".to_string())
                .unwrap(),
        ));
        // catch_status=false, so even 500 is returned as Ok
        let result = respond(response, false);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    fn test_token_response_from_resp_invalid_json() {
        let response = request::Response::Http(crate::backend::connection::Response::from(
            http::response::Builder::new()
                .body("not valid json {{{{".to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response);
        assert!(result.is_err());
    }

    #[test]
    fn test_request_err_to_registry_other_error() {
        let other_err = request::RequestError::Common("some other error".to_string());
        let result = request_err_to_registry(other_err);
        assert!(matches!(
            result,
            RegistryBackendError::Request(ConnectionError::ErrorWithMsg(msg))
                if msg.contains("some other error")
        ));
    }

    #[test]
    fn test_hash_cache_remove_nonexistent() {
        let cache: HashCache<String> = HashCache::new();
        // Removing a key that doesn't exist should not panic
        cache.remove("nonexistent");
        assert_eq!(cache.get("nonexistent"), None);
    }

    #[test]
    fn test_cache_set_skips_when_last_equals_current() {
        let cache = Cache::new("initial".to_owned());
        // set() is a no-op when last == current (dedup guard)
        cache.set("same_value", "same_value".to_owned());
        assert_eq!(cache.get(), "initial");
    }

    #[test]
    fn test_state_url_with_query() {
        let state = create_state(true);
        let url = state.url("/blobs/sha256:abc", &["scope=read"]).unwrap();
        assert!(url.contains("scope=read"));
        assert!(url.contains("/v2/library/test/blobs/sha256:abc"));
    }

    #[test]
    fn test_state_url_with_multiple_queries() {
        let state = create_state(true);
        let url = state.url("/tags/list", &["n=100", "last=latest"]).unwrap();
        assert!(url.contains("n=100"));
        assert!(url.contains("last=latest"));
        assert!(url.contains("&"));
    }

    #[test]
    fn test_parse_auth_basic_with_realm() {
        let hdr = HeaderValue::from_str(r#"Basic realm="https://registry.example.com""#).unwrap();
        let auth = RegistryState::parse_auth([&hdr]);
        assert!(matches!(
            auth,
            Some(Auth::Basic(b)) if b.realm == "https://registry.example.com"
        ));
    }

    #[test]
    fn test_parse_auth_bearer_missing_service() {
        let hdr =
            HeaderValue::from_str(r#"Bearer realm="https://auth.example.com/token""#).unwrap();
        let auth = RegistryState::parse_auth([&hdr]);
        assert!(matches!(
            auth,
            Some(Auth::Bearer(b)) if b.realm == "https://auth.example.com/token" && b.service.is_empty()
        ));
    }

    #[test]
    fn test_parse_auth_challenge_list() {
        // Scheme and parameter names are case-insensitive.
        let hdr = HeaderValue::from_static(r#"bearer REALM="https://a.example/t",Service="s""#);
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Bearer(b)) if b.realm == "https://a.example/t" && b.service == "s"
        ));
        let hdr = HeaderValue::from_static("BASIC");
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Basic(_))
        ));

        // Quoted values keep `,`, `=` and escaped quotes.
        let hdr = HeaderValue::from_static(
            r#"Bearer realm="https://a.example/token?x=1,y=2",service="s",scope="repository:r:pull,push",error="say \"hi\"""#,
        );
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Bearer(b)) if b.realm == "https://a.example/token?x=1,y=2"
                && b.scope == "repository:r:pull,push"
        ));

        // Unquoted values and whitespace around `=`.
        let hdr = HeaderValue::from_static("Bearer realm = https://a.example/t , service=s");
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Bearer(b)) if b.realm == "https://a.example/t" && b.service == "s"
        ));

        // Several challenges in one header: Bearer wins over Basic in either order.
        for value in [
            r#"Basic realm="b", Bearer realm="https://a.example/t",service="s""#,
            r#"Bearer realm="https://a.example/t",service="s", Basic realm="b""#,
        ] {
            let hdr = HeaderValue::from_str(value).unwrap();
            assert!(
                matches!(RegistryState::parse_auth([&hdr]), Some(Auth::Bearer(b)) if b.service == "s"),
                "{value}"
            );
        }
        let hdr = HeaderValue::from_static(r#"Digest realm="d", Basic realm="b""#);
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Basic(b)) if b.realm == "b"
        ));

        // Bytes outside visible ASCII must not panic.
        let hdr = HeaderValue::from_bytes(b"Basic realm=\"r\xe9gistry\"").unwrap();
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Basic(_))
        ));
    }

    #[test]
    fn test_parse_auth_bearer_without_realm_falls_back_to_basic() {
        let hdr = HeaderValue::from_static(r#"Basic realm="r", Bearer error="invalid_token""#);
        assert!(matches!(
            RegistryState::parse_auth([&hdr]),
            Some(Auth::Basic(b)) if b.realm == "r"
        ));
    }

    #[test]
    fn test_parse_auth_reads_every_header_field() {
        let basic = HeaderValue::from_static(r#"Basic realm="r""#);
        let bearer = HeaderValue::from_static(r#"Bearer realm="https://a.example/t",service="s""#);
        assert!(matches!(
            RegistryState::parse_auth([&basic, &bearer]),
            Some(Auth::Bearer(b)) if b.service == "s"
        ));
    }

    #[test]
    fn test_parse_auth_bearer_no_scope() {
        let hdr = HeaderValue::from_str(
            r#"Bearer realm="https://auth.example.com/token",service="example.com""#,
        )
        .unwrap();
        let auth = RegistryState::parse_auth([&hdr]);
        assert!(matches!(
            auth,
            Some(Auth::Bearer(b)) if b.scope.is_empty() && b.realm == "https://auth.example.com/token"
        ));
    }

    #[test]
    fn test_parse_auth_unknown_scheme() {
        let hdr = HeaderValue::from_str(r#"Digest realm="example.com""#).unwrap();
        let auth = RegistryState::parse_auth([&hdr]);
        assert!(auth.is_none());
    }

    #[test]
    fn test_first_renew_allows_re_execution() {
        let first = First::new();
        let mut count = 0u32;
        first.once(|| count += 1);
        assert_eq!(count, 1);

        // Without renew, once is a no-op
        first.once(|| count += 1);
        assert_eq!(count, 1);

        // After renew, once executes again
        first.renew();
        first.once(|| count += 1);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_first_handle_error_allows_retry() {
        let first = First::new();
        let mut attempts = 0u32;

        // First handle() call fails — error triggers renew() inside once()
        let result: Option<BackendResult<u32>> = first.handle(&mut || {
            attempts += 1;
            Err(BackendError::Registry(RegistryBackendError::Common(
                "fail".to_string(),
            )))
        });
        assert!(result.is_some());
        assert!(result.unwrap().is_err());
        assert_eq!(attempts, 1);

        // After error+renew, a second handle() call can execute again
        let result2: Option<BackendResult<u32>> = first.handle(&mut || {
            attempts += 1;
            Ok(42)
        });
        assert_eq!(result2.unwrap().unwrap(), 42);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn test_registry_state_clear_cached_auth() {
        let state = create_state(true);

        // Set a cached auth token and a token expiry.
        let last = state.cached_auth.get();
        state
            .cached_auth
            .set(&last, "Bearer eyJhbGciOiJSUzI1NiJ9".to_string());
        state
            .token_expired_at
            .store(Some(Arc::new(9_999_999_999u64)));
        state
            .token_refresh_at
            .store(Some(Arc::new(9_999_999_000u64)));

        assert_eq!(state.cached_auth.get(), "Bearer eyJhbGciOiJSUzI1NiJ9");
        assert!(state.token_expired_at.load().is_some());
        assert!(state.token_refresh_at.load().is_some());

        state.clear_cached_auth();

        assert_eq!(
            state.cached_auth.get(),
            "",
            "cached_auth should be empty after clear"
        );
        assert!(
            state.token_expired_at.load().is_none(),
            "token_expired_at should be None after clear"
        );
        // The two must clear together: a stale refresh instant with no expiry would
        // have the background thread refresh against auth that is already gone.
        assert!(
            state.token_refresh_at.load().is_none(),
            "token_refresh_at should be None after clear"
        );
    }

    #[test]
    fn test_token_refresh_jitter_is_proportional_and_capped() {
        // Proportional branch: one tenth of the lifetime. At the default 10-minute
        // token expiration that is a 60s spread, versus the 10s flat window this
        // replaced.
        assert_eq!(
            token_refresh_jitter_max(REGISTRY_DEFAULT_TOKEN_EXPIRATION),
            60
        );
        assert_eq!(token_refresh_jitter_max(1800), 180);

        // Capped branch: the cap binds from a 50-minute lifetime upwards, so a
        // long-lived token is not thrown away absurdly early.
        assert_eq!(
            token_refresh_jitter_max(REGISTRY_TOKEN_REFRESH_JITTER_MAX * 10),
            REGISTRY_TOKEN_REFRESH_JITTER_MAX
        );
        assert_eq!(
            token_refresh_jitter_max(3600),
            REGISTRY_TOKEN_REFRESH_JITTER_MAX
        );
        assert_eq!(
            token_refresh_jitter_max(24 * 3600),
            REGISTRY_TOKEN_REFRESH_JITTER_MAX
        );

        // A very short TTL yields no jitter room at all — `token_refresh_at` relies
        // on this to avoid a modulo by zero.
        assert_eq!(token_refresh_jitter_max(5), 0);
    }

    #[test]
    fn test_token_refresh_at_lands_inside_the_expected_window() {
        const NOW: u64 = 1_000_000;
        const TTL: u64 = 3600;
        let expires_at = NOW + TTL;
        // margin + jitter, where jitter ∈ [0, ttl/10].
        let earliest = expires_at - REGISTRY_TOKEN_REFRESH_MARGIN - token_refresh_jitter_max(TTL);
        let latest = expires_at - REGISTRY_TOKEN_REFRESH_MARGIN;

        // Sample repeatedly: the jitter is random per call, so assert the invariant
        // rather than a value, and check the window is actually being used.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let at = token_refresh_at(NOW, TTL);
            assert!(
                (earliest..=latest).contains(&at),
                "refresh instant {at} outside [{earliest}, {latest}]"
            );
            seen.insert(at);
        }
        assert!(
            seen.len() > 1,
            "jitter should spread refreshes across the window, got {:?}",
            seen
        );
    }

    #[test]
    fn test_token_refresh_at_never_precedes_now() {
        // The margin alone exceeds this lifetime; the answer must be "refresh now",
        // not an instant in the past (which would underflow or refresh forever).
        assert_eq!(token_refresh_at(1_000_000, 1), 1_000_000);
        assert_eq!(token_refresh_at(0, 0), 0);
    }

    #[test]
    fn test_redirect_location_resolves_relative_against_request_url() {
        // A `Location` may be a relative-ref (RFC 7231), which registries behind a
        // path-rewriting proxy do emit. `Url::parse` alone rejects those with
        // RelativeUrlWithoutBase, so the blob read must join against the request URL.
        // Mirrors the resolution in RegistryReader::try_read.
        let request_url = "https://registry.example.com/v2/library/busybox/blobs/sha256:abc";
        let resolve = |location: &str| {
            Url::parse(request_url)
                .and_then(|base| base.join(location))
                .map(|u| u.to_string())
        };

        // Absolute Location (the common case) passes through unchanged, including
        // a redirect to a different host such as an S3/CDN presigned URL.
        assert_eq!(
            resolve("https://cdn.example.net/blob?sig=x").unwrap(),
            "https://cdn.example.net/blob?sig=x"
        );
        // Root-relative and path-relative forms resolve against the request URL
        // instead of failing to parse.
        assert_eq!(
            resolve("/v2/other/blobs/sha256:def").unwrap(),
            "https://registry.example.com/v2/other/blobs/sha256:def"
        );
        assert_eq!(
            resolve("../blobs/deadbeef").unwrap(),
            "https://registry.example.com/v2/library/busybox/blobs/deadbeef"
        );
        // Careful: a bare `sha256:def` is NOT path-relative — `sha256:` parses as a
        // URI scheme, so it resolves to itself. Only colon-free refs are relative.
        assert_eq!(resolve("sha256:def").unwrap(), "sha256:def");
        // Without the base, a relative Location is not a URL at all.
        assert!(Url::parse("/v2/other/blobs/sha256:def").is_err());
    }

    /// The join above is only correct if production code joins against the URL
    /// the response actually came from, which a test that re-implements the
    /// join over a literal cannot observe. This drives the real `_try_read`
    /// against a server that answers with a relative `Location`, so the
    /// resolution, the redirect request and the body all have to line up.
    ///
    /// Note what this deliberately does NOT cover: the same join is also
    /// reached after `needs_fallback_http` downgrades an https reader to http,
    /// which is the case where the request URL and the originally-built URL
    /// differ. That path is unreachable from a test today because
    /// `needs_fallback_http` matches OpenSSL's wording ("wrong version
    /// number", "ssl") while this client is rustls, which reports
    /// `InvalidMessage(InvalidContentType)` for the same situation -- see the
    /// note on that function.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_relative_redirect_is_resolved_against_the_request_url() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        const BODY: &[u8] = b"redirected-blob-body";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        // Requests seen: the initial GET, then the redirect it named.
        let http_requests = Arc::new(AtomicUsize::new(0));

        let shutdown_srv = shutdown.clone();
        let http_srv = http_requests.clone();
        thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !shutdown_srv.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let seen = http_srv.fetch_add(1, Ordering::Relaxed);
                let response = if seen == 0 {
                    // Relative Location: the shape a path-rewriting proxy in
                    // front of a plain-HTTP registry emits.
                    "HTTP/1.1 307 Temporary Redirect\r\n\
                     Location: /v2/library/test/blobs/redirected\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        BODY.len(),
                        String::from_utf8_lossy(BODY)
                    )
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: addr.to_string(),
            repo: "library/test".to_string(),
            retry_limit: 0,
            timeout: 5,
            connect_timeout: 5,
            ..Default::default()
        };
        let registry = Registry::new(&config, Some("test-relative-redirect")).unwrap();
        let reader = registry.get_reader("sha256:abc").unwrap();

        let mut buf = vec![0u8; BODY.len()];
        let read = reader.try_read(&mut buf, 0);
        shutdown.store(true, Ordering::Relaxed);

        let read = read.expect("the redirected blob read must succeed");
        assert_eq!(read, BODY.len());
        assert_eq!(&buf, BODY);
        // Two requests: the blob GET and the redirect it named. A relative
        // Location that failed to resolve would error out before the second.
        assert_eq!(
            http_requests.load(Ordering::Relaxed),
            2,
            "the relative Location must resolve into a fetchable redirect request"
        );
    }

    /// Serve `response` to every request on a fresh port; returns the address and a stop flag.
    #[cfg(feature = "backend-registry")]
    fn serve_canned(response: String) -> (std::net::SocketAddr, Arc<AtomicBool>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = shutdown.clone();
        thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !shutdown_srv.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut buf = [0u8; 2048];
                if stream.read(&mut buf).unwrap_or(0) == 0 {
                    continue;
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, shutdown)
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_range_read_rejects_responses_that_ignore_the_range() {
        const BLOB: &[u8] = b"0123456789abcdefghij";
        let read_at = |response: String, offset: u64, len: usize| {
            let (addr, shutdown) = serve_canned(response);
            let config = RegistryConfig {
                scheme: "http".to_string(),
                host: addr.to_string(),
                repo: "library/test".to_string(),
                retry_limit: 0,
                timeout: 5,
                connect_timeout: 5,
                ..Default::default()
            };
            let registry = Registry::new(&config, Some("test-range-status")).unwrap();
            let reader = registry.get_reader("sha256:abc").unwrap();
            let mut buf = vec![0u8; len];
            let res = reader.try_read(&mut buf, offset).map(|n| buf[..n].to_vec());
            shutdown.store(true, Ordering::Relaxed);
            res
        };
        let full = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            BLOB.len(),
            String::from_utf8_lossy(BLOB)
        );

        // A server ignoring `Range` returns the whole blob from offset 0: correct only
        // when the requested range starts there.
        assert_eq!(read_at(full.clone(), 0, 5).unwrap(), &BLOB[..5]);
        let err = read_at(full, 10, 5).unwrap_err();
        assert!(err.to_string().contains("200"), "{err}");

        let partial = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-14/20\r\n\
                       Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
            .to_string();
        assert_eq!(read_at(partial, 10, 5).unwrap(), b"abcde");

        // A redirect without `Location` carries no blob data.
        let redirect = "HTTP/1.1 307 Temporary Redirect\r\nContent-Length: 5\r\n\
                        Connection: close\r\n\r\nnoise"
            .to_string();
        let err = read_at(redirect, 0, 5).unwrap_err();
        assert!(err.to_string().contains("307"), "{err}");

        // dfdaemon < 1.4.0 serves a Range it satisfied itself as `200 OK` with a
        // correct `Content-Range`: the header, not the status, says which bytes arrived.
        let ok_with_range = "HTTP/1.1 200 OK\r\nContent-Range: bytes 10-14/20\r\n\
                             Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
            .to_string();
        assert_eq!(read_at(ok_with_range, 10, 5).unwrap(), b"abcde");

        // A 206 whose `Content-Range` starts elsewhere carries the wrong bytes.
        let wrong_partial = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/20\r\n\
                             Content-Length: 5\r\nConnection: close\r\n\r\n01234"
            .to_string();
        let err = read_at(wrong_partial, 10, 5).unwrap_err();
        assert!(
            err.to_string().contains("206") && err.to_string().contains("bytes 0-4/20"),
            "{err}"
        );
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_credentials_never_go_to_a_cleartext_realm_of_an_https_registry() {
        let token = r#"{"token":"t","expires_in":300}"#;
        let (addr, shutdown) = serve_canned(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{token}",
            token.len()
        ));
        let auth = BearerAuth {
            realm: format!("http://{addr}/token"),
            service: "registry".to_string(),
            scope: "repository:library/test:pull".to_string(),
        };
        let fetch = |scheme: &str, id: &str| {
            let config = RegistryConfig {
                scheme: scheme.to_string(),
                host: "registry.realm.test".to_string(),
                repo: "library/test".to_string(),
                auth: Some(nydus_api::RedactedString::new("dGVzdDpwYXNz")),
                retry_limit: 0,
                timeout: 5,
                connect_timeout: 5,
                ..Default::default()
            };
            let registry = Registry::new(&config, Some(id)).unwrap();
            registry
                .state
                .fetch_token(&auth, &registry.request, Method::GET)
                .map(|_| ())
        };

        let refused = fetch("https", "test-realm-https");
        // A plain-http registry already sends its credentials in cleartext.
        let allowed = fetch("http", "test-realm-http");
        shutdown.store(true, Ordering::Relaxed);
        assert!(
            matches!(refused, Err(RegistryBackendError::InsecureTokenRealm(ref r)) if *r == auth.realm),
            "{refused:?}"
        );
        allowed.unwrap();
    }

    #[test]
    fn test_stream_read_default_returns_unsupported() {
        // Verify the default BlobReader::try_stream_read() returns Unsupported.
        // RegistryReader overrides this — tested via integration/e2e with a real server.
        struct DummyReader;
        impl BlobReader for DummyReader {
            fn blob_size(&self) -> BackendResult<u64> {
                Ok(100)
            }
            fn try_read(&self, _buf: &mut [u8], _offset: u64) -> BackendResult<usize> {
                Ok(0)
            }
            fn metrics(&self) -> &nydus_utils::metrics::BackendMetrics {
                unimplemented!()
            }
        }

        let reader = DummyReader;
        let result = reader.try_stream_read(0, None);
        assert!(result.is_err());
        let err = result.err().unwrap();
        match err {
            BackendError::Unsupported(msg) => {
                assert!(msg.contains("streaming read not supported"));
            }
            other => panic!("expected Unsupported, got: {:?}", other),
        }
    }

    /// Serve one canned response per request, in order (the last one repeats); `{addr}`
    /// in a response becomes the server address. Returns the address, the request lines
    /// seen and a stop flag.
    #[cfg(feature = "backend-registry")]
    fn serve_sequence(
        responses: Vec<String>,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::Mutex<Vec<String>>>,
        Arc<AtomicBool>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (shutdown_srv, seen_srv) = (shutdown.clone(), seen.clone());
        thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !shutdown_srv.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let mut seen = seen_srv.lock().unwrap();
                let response = &responses[seen.len().min(responses.len() - 1)];
                seen.push(line);
                drop(seen);
                let response = response.replace("{addr}", &addr.to_string());
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, seen, shutdown)
    }

    /// Fetch a bearer token from a realm on one test server with `proxy` pointed at another;
    /// returns the request lines each saw.
    #[cfg(feature = "backend-registry")]
    fn token_request_route(proxy: ProxyConfig) -> (Vec<String>, Vec<String>) {
        const TOKEN: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: 14\r\nConnection: close\r\n\r\n{\"token\":\"t1\"}";
        let (proxy_addr, proxy_seen, proxy_stop) = serve_sequence(vec![TOKEN.to_string()]);
        let (realm_addr, realm_seen, realm_stop) = serve_sequence(vec![TOKEN.to_string()]);
        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: "registry.invalid".to_string(),
            repo: "library/test".to_string(),
            timeout: 5,
            connect_timeout: 5,
            proxy: ProxyConfig {
                url: format!("http://{proxy_addr}"),
                fallback: false,
                ..proxy
            },
            ..Default::default()
        };
        let registry = Registry::new(&config, Some("test-token-route")).unwrap();
        let auth = BearerAuth {
            realm: format!("http://{realm_addr}/token"),
            service: "registry".to_string(),
            scope: "repository:library/test:pull".to_string(),
        };
        let token = registry.state.get_token(auth, &registry.request);
        proxy_stop.store(true, Ordering::Relaxed);
        realm_stop.store(true, Ordering::Relaxed);
        assert_eq!(token.expect("token request must succeed").token, "t1");
        let seen = |s: Arc<std::sync::Mutex<Vec<String>>>| s.lock().unwrap().clone();
        (seen(proxy_seen), seen(realm_seen))
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_token_request_goes_through_a_forward_proxy() {
        let (proxy, realm) = token_request_route(ProxyConfig {
            auth_via_proxy: true,
            ..Default::default()
        });
        assert!(realm.is_empty(), "token went direct: {realm:?}");
        assert_eq!(proxy.len(), 1, "{proxy:?}");
        // A forward proxy gets the absolute URI of the realm.
        assert!(
            proxy[0].starts_with("POST http://") && proxy[0].contains("/token"),
            "{proxy:?}"
        );
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_token_request_stays_direct_by_default() {
        let (proxy, realm) = token_request_route(ProxyConfig::default());
        assert!(proxy.is_empty(), "token went through the proxy: {proxy:?}");
        assert_eq!(realm.len(), 1, "{realm:?}");
        assert!(realm[0].starts_with("POST /token"), "{realm:?}");
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_token_request_stays_direct_for_a_dragonfly_proxy() {
        let (proxy, realm) = token_request_route(ProxyConfig {
            ping_url: "http://127.0.0.1:1/server/ping".to_string(),
            use_http: true,
            dragonfly_scheduler_endpoint: "http://127.0.0.1:1".to_string(),
            ..Default::default()
        });
        assert!(proxy.is_empty(), "token went through the proxy: {proxy:?}");
        assert_eq!(realm.len(), 1, "{realm:?}");
    }

    /// Captures every log record of the process, so a test can search what was logged.
    struct CaptureLogger(std::sync::Mutex<Vec<String>>);

    impl log::Log for CaptureLogger {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, record: &log::Record) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{} {}", record.level(), record.args()));
        }
        fn flush(&self) {}
    }

    static CAPTURE: CaptureLogger = CaptureLogger(std::sync::Mutex::new(Vec::new()));

    fn captured_logs() -> &'static CaptureLogger {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            log::set_logger(&CAPTURE).expect("no other logger in the storage tests");
            log::set_max_level(log::LevelFilter::Trace);
        });
        &CAPTURE
    }

    /// A presigned redirect carries the credential that grants the blob in its query.
    /// Expiry of the cached link and failed reads both log the request URL; neither
    /// may log the query.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_presigned_redirect_query_never_reaches_the_log() {
        const SECRET: &str = "not-a-real-signature-0123";
        let logs = captured_logs();
        let redirect = format!(
            "HTTP/1.1 307 Temporary Redirect\r\n\
             Location: http://{{addr}}/presigned-redaction-test/blob?X-Amz-Signature={SECRET}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let body = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\n\
                    Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
            .to_string();
        let expired = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string();
        let failed =
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string();
        let (addr, seen, shutdown) =
            serve_sequence(vec![redirect.clone(), body, expired, redirect, failed]);

        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: addr.to_string(),
            repo: "library/test".to_string(),
            timeout: 5,
            connect_timeout: 5,
            ..Default::default()
        };
        let registry = Registry::new(&config, Some("test-redacted-redirect")).unwrap();
        let reader = registry.get_reader("sha256:abc").unwrap();
        let mut buf = [0u8; 5];
        // The first read caches the redirect; the second finds it expired (401), resolves
        // it again and then fails at the store, which retry_op logs on every attempt.
        assert_eq!(reader.read(&mut buf, 0).unwrap(), 5);
        assert!(reader.read(&mut buf, 0).is_err());
        shutdown.store(true, Ordering::Relaxed);

        let requests = seen.lock().unwrap().clone();
        assert!(
            requests.iter().filter(|l| l.contains(SECRET)).count() >= 3,
            "the presigned URL is still requested in full: {requests:?}"
        );
        let logs = logs.0.lock().unwrap();
        assert!(
            logs.iter()
                .any(|l| l.contains("redirected link has expired")
                    && l.contains("/presigned-redaction-test/blob")),
            "the expiry is logged: {logs:?}"
        );
        assert!(
            logs.iter()
                .any(|l| l.starts_with("ERROR") && l.contains("/presigned-redaction-test/blob")),
            "the failed read is logged with its URL: {logs:?}"
        );
        let leaked: Vec<_> = logs.iter().filter(|l| l.contains(SECRET)).collect();
        assert!(leaked.is_empty(), "signature logged: {leaked:?}");
    }

    /// A peer that sends the headers and part of the body, then goes silent without
    /// closing (lost NAT state, a wedged mirror). The read must fail once no data has
    /// arrived for the configured timeout, so the caller can retry, instead of waiting
    /// forever: on the fanotify path that wait is an unanswered permission event.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_read_fails_when_the_body_stalls() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = shutdown.clone();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-9/10\r\n\
                  Content-Length: 10\r\n\r\nabcde",
            );
            let _ = stream.flush();
            // Hold the connection open without sending the rest.
            while !shutdown_srv.load(Ordering::Relaxed) {
                thread::sleep(std::time::Duration::from_millis(20));
            }
        });

        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: addr.to_string(),
            repo: "library/test".to_string(),
            retry_limit: 0,
            timeout: 1,
            connect_timeout: 1,
            ..Default::default()
        };
        let (done, result) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let registry = Registry::new(&config, Some("test-stalled-body")).unwrap();
            let reader = registry.get_reader("sha256:abc").unwrap();
            let mut buf = [0u8; 10];
            let _ = done.send(reader.try_read(&mut buf, 0).map_err(|e| e.to_string()));
        });
        let read = result.recv_timeout(std::time::Duration::from_secs(15));
        shutdown.store(true, Ordering::Relaxed);
        let err = read
            .expect("a read whose body stalls must fail, not hang")
            .expect_err("a stalled body is not a successful read");
        assert!(err.contains("no data"), "{err}");
    }

    /// A cached redirect is a presigned URL that can die in more ways than a 401/403: the
    /// store may answer an expired or revoked link with 404/410 (or 400), or be gone
    /// entirely. Each of these resolves the redirect again through the registry once,
    /// instead of failing every read of the blob on the dead link.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_dead_cached_redirect_is_resolved_again() {
        let body = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\n\
                    Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
            .to_string();
        let redirect_to = |target: &str| {
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        };
        let read_twice = |host: String| {
            let config = RegistryConfig {
                scheme: "http".to_string(),
                host,
                repo: "library/test".to_string(),
                retry_limit: 0,
                timeout: 5,
                connect_timeout: 5,
                ..Default::default()
            };
            let registry = Registry::new(&config, Some("test-dead-redirect")).unwrap();
            let reader = registry.get_reader("sha256:abc").unwrap();
            let mut buf = [0u8; 5];
            assert_eq!(reader.try_read(&mut buf, 0).unwrap(), 5);
            (reader, buf)
        };

        // The store answers the cached link with 404 Not Found.
        let gone = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (addr, seen, shutdown) = serve_sequence(vec![
            redirect_to("http://{addr}/store/blob"),
            body.clone(),
            gone.to_string(),
            redirect_to("http://{addr}/store/blob"),
            body.clone(),
        ]);
        let (reader, mut buf) = read_twice(addr.to_string());
        let read = reader.try_read(&mut buf, 0);
        shutdown.store(true, Ordering::Relaxed);
        assert_eq!(read.unwrap(), 5, "requests: {:?}", seen.lock().unwrap());
        assert_eq!(&buf, b"abcde");

        // The store is gone: the cached link no longer connects.
        let (store_a, _, store_a_down) = serve_sequence(vec![body.clone()]);
        let (store_b, _, store_b_down) = serve_sequence(vec![body.clone()]);
        let (registry, seen, registry_down) = serve_sequence(vec![
            redirect_to(&format!("http://{store_a}/blob")),
            redirect_to(&format!("http://{store_b}/blob")),
        ]);
        let (reader, mut buf) = read_twice(registry.to_string());
        store_a_down.store(true, Ordering::Relaxed);
        // Wait until the listener is closed, so the cached link is refused.
        let refused = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::net::TcpStream::connect(store_a).is_ok() {
            assert!(std::time::Instant::now() < refused, "store A still accepts");
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let read = reader.try_read(&mut buf, 0);
        registry_down.store(true, Ordering::Relaxed);
        store_b_down.store(true, Ordering::Relaxed);
        assert_eq!(read.unwrap(), 5, "requests: {:?}", seen.lock().unwrap());
        assert_eq!(
            seen.lock().unwrap().len(),
            2,
            "the redirect is resolved again"
        );
    }

    /// 429 (rate limited) and 416 (range not satisfiable) say nothing about whether the
    /// cached link is still good, so they leave it cached for retry_op's next attempt
    /// instead of sending the read back through the registry.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_cached_redirect_survives_statuses_that_do_not_condemn_it() {
        let body = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\n\
                    Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
            .to_string();
        let status = |line: &str| {
            format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        };
        let (addr, seen, shutdown) = serve_sequence(vec![
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{addr}/kept-link/blob\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            body.clone(),
            status("429 Too Many Requests"),
            status("416 Range Not Satisfiable"),
            body,
        ]);
        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: addr.to_string(),
            repo: "library/test".to_string(),
            retry_limit: 0,
            timeout: 5,
            connect_timeout: 5,
            ..Default::default()
        };
        let registry = Registry::new(&config, Some("test-kept-redirect")).unwrap();
        let reader = registry.get_reader("sha256:abc").unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(reader.try_read(&mut buf, 0).unwrap(), 5);
        assert!(reader.try_read(&mut buf, 0).is_err());
        assert!(reader.try_read(&mut buf, 0).is_err());
        let last = reader.try_read(&mut buf, 0);
        shutdown.store(true, Ordering::Relaxed);
        assert_eq!(last.unwrap(), 5);

        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert!(
            requests[1..].iter().all(|l| l.contains("/kept-link/blob")),
            "the cached link is reused, not resolved again: {requests:?}"
        );
    }

    /// A 404 from the origin is final. A 403 may be an expired link, and a proxy's 404 says
    /// nothing about the origin, so both are retried.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_read_does_not_retry_a_blob_the_origin_does_not_have() {
        for (status, via_proxy, attempts) in [
            ("404 Not Found", false, 1),
            ("403 Forbidden", false, 2),
            ("404 Not Found", true, 2),
        ] {
            let (addr, seen, shutdown) = serve_sequence(vec![
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\n\
                 Content-Length: 5\r\nConnection: close\r\n\r\nabcde"
                    .to_string(),
            ]);
            let mut config = RegistryConfig {
                scheme: "http".to_string(),
                host: addr.to_string(),
                repo: "library/test".to_string(),
                timeout: 5,
                connect_timeout: 5,
                ..Default::default()
            };
            if via_proxy {
                config.proxy.url = format!("http://{addr}");
            }
            let id = format!("test-final-404-{status}-{via_proxy}");
            let registry = Registry::new(&config, Some(&id)).unwrap();
            let reader = registry.get_reader("sha256:abc").unwrap();
            let read = reader.read(&mut [0u8; 5], 0);
            shutdown.store(true, Ordering::Relaxed);

            assert_eq!(read.is_ok(), attempts == 2, "{status}: {read:?}");
            assert_eq!(seen.lock().unwrap().len(), attempts, "{status}");
        }
    }

    /// An error response whose body stops arriving must not hang the read, and must still
    /// fail it with its HTTP status: retry and dead-redirect decisions rest on the status.
    #[cfg(feature = "backend-registry")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support io_uring")]
    fn test_read_fails_when_an_error_body_stalls() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let store = TcpListener::bind("127.0.0.1:0").unwrap();
        let store_addr = store.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = shutdown.clone();
        thread::spawn(move || {
            let Ok((mut stream, _)) = store.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ =
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 100\r\n\r\npartial");
            let _ = stream.flush();
            // Hold the connection open without sending the rest.
            while !shutdown_srv.load(Ordering::Relaxed) {
                thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        let (registry_addr, _, registry_down) = serve_sequence(vec![format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{store_addr}/blob\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        )]);

        let config = RegistryConfig {
            scheme: "http".to_string(),
            host: registry_addr.to_string(),
            repo: "library/test".to_string(),
            retry_limit: 0,
            timeout: 1,
            connect_timeout: 1,
            ..Default::default()
        };
        let (done, result) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let registry = Registry::new(&config, Some("test-stalled-error-body")).unwrap();
            let reader = registry.get_reader("sha256:abc").unwrap();
            let mut buf = [0u8; 10];
            let _ = done.send(reader.try_read(&mut buf, 0).map_err(|e| e.to_string()));
        });
        let read = result.recv_timeout(std::time::Duration::from_secs(15));
        shutdown.store(true, Ordering::Relaxed);
        registry_down.store(true, Ordering::Relaxed);
        let err = read
            .expect("a read whose error body stalls must fail, not hang")
            .expect_err("a 404 is not a successful read");
        // The status survives the stalled body, so callers can still act on it.
        assert!(err.contains("404"), "{err}");
    }
}
