// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Storage backends to read blob data from Registry, OSS, disk, file system etc.
//!
//! There are several types of storage backend drivers implemented:
//! - [Registry](registry/struct.Registry.html): backend driver to access blobs on container image
//!   registry.
//! - [Oss](oss/struct.Oss.html): backend driver to access blobs on Oss(Object Storage System).
//! - [LocalFs](localfs/struct.LocalFs.html): backend driver to access blobs on local file system.
//!   The [LocalFs](localfs/struct.LocalFs.html) storage backend supports backend level data
//!   prefetching, which is to load data into page cache.
//! - [LocalDisk](localdisk/struct.LocalDisk.html): backend driver to access blobs on local disk.

use std::fmt;
use std::io::Read;
use std::thread::sleep;
use std::time::SystemTime;
use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use fuse_backend_rs::file_buf::FileVolatileSlice;
use nydus_utils::metrics::{BackendMetrics, ERROR_HOLDER};

use crate::StorageError;
use crate::utils::{AlignedBuf, alloc_buf, copyv};

#[cfg(any(
    feature = "backend-oss",
    feature = "backend-registry",
    feature = "backend-s3",
    feature = "backend-http-proxy",
))]
pub mod connection;
#[cfg(feature = "backend-http-proxy")]
pub mod http_proxy;
#[cfg(feature = "backend-localdisk")]
pub mod localdisk;
#[cfg(feature = "backend-localfs")]
pub mod localfs;
#[cfg(any(feature = "backend-oss", feature = "backend-s3"))]
pub mod object_storage;
#[cfg(feature = "backend-oss")]
pub mod oss;
#[cfg(feature = "backend-registry")]
pub mod registry;
#[cfg(feature = "backend-s3")]
pub mod s3;

pub mod pauser;
#[cfg(feature = "backend-dragonfly-proxy")]
pub mod proxy;
pub mod qps;
#[cfg(any(
    feature = "backend-oss",
    feature = "backend-registry",
    feature = "backend-s3",
    feature = "backend-http-proxy",
))]
pub mod request;
#[cfg(feature = "backend-oss")]
pub mod url_encoding;

/// Source of a backend read request, used for retry policy decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestSource {
    /// On-demand read triggered by user I/O.
    #[default]
    OnDemand,
    /// Background prefetch read.
    Prefetch,
}

impl fmt::Display for RequestSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestSource::OnDemand => write!(f, "ondemand"),
            RequestSource::Prefetch => write!(f, "prefetch"),
        }
    }
}

/// Per-request context for proxy-aware backend operations.
///
/// Tracks request source (on-demand vs prefetch), proxy routing state,
/// and error information across retry attempts.
#[derive(Debug, Clone, Default)]
pub struct BackendContext {
    /// Whether this request is on-demand or prefetch.
    pub request_source: RequestSource,
    /// Whether the backend reads local storage, where a failed read has no outage to wait out.
    pub local: bool,
    /// HTTP method of the request (e.g., "GET").
    pub method: String,
    /// Request URL for logs, passed through [`redact_url`]: a presigned redirect
    /// carries its credential in the query.
    pub url: String,
    /// Whether the current attempt is going through a proxy.
    pub using_proxy: bool,
    /// Set to true to bypass the proxy and request directly from source.
    pub disable_proxy: bool,
    /// Set to true to disable Dragonfly SDK mode and fall back to HTTP proxy.
    pub disable_proxy_sdk: bool,
    /// Whether the current attempt is using Dragonfly SDK.
    pub using_proxy_sdk: bool,
    /// Error message from the last failed attempt.
    pub error: Option<String>,
}

pub use nydus_api::redact_url;

/// Global QPS limiter for requests falling back from a proxy to the source backend, limited to
/// 1 QPS. The proxy absorbs the load of a whole cluster, which must not reach the origin at once
/// when it fails. Requests that never used a proxy are not limited.
pub static BACKEND_QPS_LIMITER: std::sync::LazyLock<self::qps::QpsLimiter> =
    std::sync::LazyLock::new(|| self::qps::QpsLimiter::new(1.0));
/// Global pauser for backend requests, allows pausing all requests.
pub static BACKEND_PAUSER: std::sync::LazyLock<self::pauser::Pauser> =
    std::sync::LazyLock::new(self::pauser::Pauser::new);

/// Error codes related to storage backend operations.
///
/// Note the `{:?}` in three of the messages below: `Registry`, `LocalDisk` and `Request` have
/// always rendered their cause with `Debug` rather than `Display`, and callers' log output is
/// matched against that in smoke tests, so the formatting is reproduced exactly rather than
/// tidied up.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// Unsupported operation.
    #[error("{0}")]
    Unsupported(String),
    /// Failed to copy data from/into blob.
    #[error("failed to copy data, {0}")]
    CopyData(#[source] StorageError),
    #[cfg(any(
        feature = "backend-oss",
        feature = "backend-registry",
        feature = "backend-s3",
        feature = "backend-http-proxy",
    ))]
    /// The HTTP client backing a network backend could not be built.
    ///
    /// Construction-time failure, distinct from [`BackendError::Request`], which is a request
    /// that was issued and failed.
    #[error("failed to set up the backend connection, {0}")]
    Connection(#[source] self::connection::ConnectionError),
    #[cfg(feature = "backend-localdisk")]
    /// Error from LocalDisk storage backend.
    #[error("{0:?}")]
    LocalDisk(#[source] self::localdisk::LocalDiskError),
    #[cfg(feature = "backend-registry")]
    /// Error from Registry storage backend.
    #[error("{0:?}")]
    Registry(#[source] self::registry::RegistryBackendError),
    #[cfg(feature = "backend-localfs")]
    /// Error from LocalFs storage backend.
    #[error("{0}")]
    LocalFs(#[source] self::localfs::LocalFsError),
    #[cfg(any(feature = "backend-oss", feature = "backend-s3"))]
    /// Error from object storage backend.
    #[error("{0}")]
    ObjectStorage(#[source] self::object_storage::ObjectStorageError),
    #[cfg(feature = "backend-http-proxy")]
    /// Error from local http proxy backend.
    #[error("{0}")]
    HttpProxy(#[source] self::http_proxy::HttpProxyError),
    #[cfg(any(
        feature = "backend-oss",
        feature = "backend-registry",
        feature = "backend-s3",
        feature = "backend-http-proxy",
    ))]
    /// Error from the request routing layer.
    #[error("request error: {0:?}")]
    Request(#[source] self::request::RequestError),
}

/// Specialized `Result` for storage backends.
pub type BackendResult<T> = std::result::Result<T, BackendError>;

impl BackendError {
    /// Returns true if this error represents a proxy-forbidden (403) response.
    pub fn is_proxy_forbidden(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::Forbidden(_),
        )) = self
        {
            return true;
        }
        false
    }

    /// Returns true if this error represents a proxy rate-limit (429) response.
    pub fn is_proxy_limited(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::TooManyRequests(_),
        )) = self
        {
            return true;
        }
        false
    }

    /// Returns true if the request found its connection shut down: the backend's filesystem
    /// was unmounted, so every later request fails the same way and a retry only delays the
    /// error.
    pub fn is_disconnected(&self) -> bool {
        #[cfg(any(
            feature = "backend-oss",
            feature = "backend-registry",
            feature = "backend-s3",
            feature = "backend-http-proxy",
        ))]
        if let Some(self::connection::ConnectionError::Disconnected) = self.connection_error() {
            return true;
        }
        false
    }

    /// Returns true if the server answered that the blob does not exist (404).
    pub fn is_not_found(&self) -> bool {
        #[cfg(any(
            feature = "backend-oss",
            feature = "backend-registry",
            feature = "backend-s3",
            feature = "backend-http-proxy",
        ))]
        if let Some(self::connection::ConnectionError::NotFound(_)) = self.connection_error() {
            return true;
        }
        false
    }

    /// Returns true if the server refused access (401 or 403).
    pub fn is_access_denied(&self) -> bool {
        #[cfg(any(
            feature = "backend-oss",
            feature = "backend-registry",
            feature = "backend-s3",
            feature = "backend-http-proxy",
        ))]
        if let Some(self::connection::ConnectionError::AccessDenied(_)) = self.connection_error() {
            return true;
        }
        false
    }

    /// The connection error in this error's chain, if any.
    #[cfg(any(
        feature = "backend-oss",
        feature = "backend-registry",
        feature = "backend-s3",
        feature = "backend-http-proxy",
    ))]
    fn connection_error(&self) -> Option<&self::connection::ConnectionError> {
        let mut err: Option<&(dyn std::error::Error + 'static)> = Some(self);
        while let Some(e) = err {
            if let Some(e) = e.downcast_ref() {
                return Some(e);
            }
            err = e.source();
        }
        None
    }

    /// Returns true if this is a proxy SDK internal error.
    pub fn is_proxy_sdk_internal(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::Internal(_),
        )) = self
        {
            return true;
        }
        false
    }
}

fn random_duration(min_millis: u64, max_millis: u64) -> Duration {
    use rand::RngExt;
    let mut rng = rand::rng();
    Duration::from_millis(rng.random_range(min_millis..=max_millis))
}

/// Proxy-aware retry loop for backend read operations.
///
/// Errors are tiered by what the proxy status *means*: a 403 is a deliberate
/// authorization denial (fatal — retrying or falling back to the origin would
/// only mask the access-control decision), whereas 429/5xx/timeout are transient
/// and the origin is the correct relief valve. See `docs/nydus-dragonfly.md`
/// ("Why 403 is fatal") for the rationale.
///
/// Retry policy:
/// - On-demand requests get 3 retries, prefetch gets 1
/// - Proxy-forbidden (403): return immediately, no retry (no origin fallback)
/// - Not found (404) when no attempt used a proxy: return immediately, the origin does not have
///   the blob
/// - Access denied (401, 403) when no attempt used a proxy: at most one more retry
/// - Proxy rate-limited (429) + prefetch: return immediately
/// - Proxy rate-limited + on-demand: disable proxy, apply QPS limiter, retry via source
/// - SDK internal error: disable SDK, retry via HTTP proxy
/// - Last on-demand retry after a proxied attempt: disable proxy and apply QPS limiter for
///   source fallback
/// - Retries without a proxy, and prefetch retries: random sleep 100ms-1s, doubled for each
///   further retry, so they outlast a brief outage and do not hit the recovering server at once
/// - On-demand retries of a local backend: no wait
pub fn retry_op<T, F>(
    metrics: &BackendMetrics,
    context: &mut BackendContext,
    data_len: usize,
    mut op: F,
) -> BackendResult<T>
where
    F: FnMut(&mut BackendContext) -> BackendResult<T>,
{
    let is_prefetch = context.request_source == RequestSource::Prefetch;
    let mut retry_count: u32 = if is_prefetch { 1 } else { 3 };
    // The waits give the server time to recover, so they do not depend on the speed of this
    // machine. Three waits, each up to twice the last, take at most 7 s, far less than readers of
    // the same chunk wait for this fill (`SINGLE_INFLIGHT_WAIT_TIMEOUT`).
    let mut backoff_factor = 1;

    loop {
        context.using_proxy_sdk = false;
        let begin_time = metrics.begin();
        let ret = op(context);

        match ret {
            Ok(val) => {
                if let Ok(duration) = SystemTime::elapsed(&begin_time) {
                    let high_latency_ms: u128 = if data_len > (4 << 20) { 1000 } else { 250 };
                    if duration.as_millis() >= high_latency_ms {
                        warn!(
                            "backend request: {} {}, chunk: {} bytes, proxy: {}, proxy sdk: {}, takes {:?}: slow request",
                            context.method,
                            context.url,
                            data_len,
                            context.using_proxy,
                            context.using_proxy_sdk,
                            duration,
                        );
                    }
                }
                context.error = None;
                metrics.end(&begin_time, data_len, false);
                return Ok(val);
            }
            Err(err) => {
                context.error = Some(format!("{:?}", err));
                if let Ok(duration) = SystemTime::elapsed(&begin_time) {
                    error!(
                        "backend request: {} {}, chunk: {} bytes, proxy: {}, proxy sdk: {}, takes {:?}, error: {}",
                        context.method,
                        context.url,
                        data_len,
                        context.using_proxy,
                        context.using_proxy_sdk,
                        duration,
                        context.error.as_deref().unwrap_or("unknown"),
                    );
                }
                metrics.end(&begin_time, data_len, true);

                let proxy_forbidden = err.is_proxy_forbidden();
                if proxy_forbidden {
                    warn!("proxy blocked the request");
                }

                let proxy_limited = err.is_proxy_limited();
                if proxy_limited {
                    warn!("proxy rate limited the request");
                }

                let proxy_sdk_internal = err.is_proxy_sdk_internal();
                if proxy_sdk_internal {
                    warn!("proxy SDK internal error, fallback to proxy mode");
                    context.disable_proxy_sdk = true;
                }

                // SDK retries internally, reduce retry count
                if context.using_proxy_sdk && !proxy_sdk_internal {
                    if is_prefetch {
                        retry_count = 0;
                    } else if retry_count > 1 {
                        retry_count = 1;
                    }
                }

                // `disable_proxy` is set only by an earlier fallback from the proxy.
                let proxied = context.using_proxy || context.disable_proxy;

                // A registry read already renewed its token and an expired blob link, so a
                // refusal is almost always permanent. One retry covers a server that refuses a
                // valid request by mistake.
                if err.is_access_denied() && !proxied {
                    retry_count = retry_count.min(1);
                }

                // Do not retry for:
                // 1. No remaining retry count
                // 2. Proxy forbidden
                // 3. Proxy limited + prefetch
                // 4. A shut-down connection, which fails every retry too: retrying it only
                //    holds the caller (and any lock it holds) through the waits between them.
                // 5. A blob the origin does not have. A proxy's 404 says nothing about the origin.
                let final_error = proxy_forbidden
                    || (proxy_limited && is_prefetch)
                    || err.is_disconnected()
                    || (err.is_not_found() && !proxied);
                if retry_count > 0 && !final_error {
                    retry_count -= 1;

                    // Proxied on-demand request, last retry or rate-limited: disable proxy, use
                    // QPS limiter
                    if (retry_count == 0 || proxy_limited) && proxied && !is_prefetch {
                        warn!(
                            "retry via source backend with QPS limiter, remains: {}",
                            retry_count
                        );
                        context.disable_proxy = true;
                        let limited = BACKEND_QPS_LIMITER.acquire();
                        if limited {
                            warn!("source backend request rate-limited by QPS limiter");
                        }
                    } else {
                        context.disable_proxy = false;
                        if is_prefetch || !(proxied || context.local) {
                            let duration = random_duration(100, 1000) * backoff_factor;
                            backoff_factor *= 2;
                            warn!(
                                "retry {}, remains: {}, sleep: {:?}",
                                context.request_source, retry_count, duration
                            );
                            sleep(duration);
                        } else {
                            warn!(
                                "retry at once, proxy: {}, remains: {}",
                                proxied, retry_count
                            );
                        }
                    }
                } else {
                    ERROR_HOLDER
                        .lock()
                        .unwrap()
                        .push(&format!("{:?}", err))
                        .unwrap_or_else(|_| error!("Failed when try to hold error"));
                    break Err(err);
                }
            }
        }
    }
}

#[async_trait]
pub trait BlobReader: Send + Sync {
    /// Get size of the blob file.
    fn blob_size(&self) -> BackendResult<u64>;

    /// Try to read a range of data from the blob file into the provided buffer.
    ///
    /// Try to read data of range [offset, offset + buf.len()) from the blob file, and returns:
    /// - bytes of data read, which may be smaller than buf.len()
    /// - error code if error happens
    fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize>;

    /// Try to read a range of data from the blob file with optional context.
    ///
    /// The context carries proxy routing state for retry decisions.
    /// Default implementation ignores the context and delegates to `try_read`.
    fn try_read_ctx(
        &self,
        buf: &mut [u8],
        offset: u64,
        _ctx: Option<&mut BackendContext>,
    ) -> BackendResult<usize> {
        self.try_read(buf, offset)
    }

    /// Whether `read()` should enforce that the backend returns exactly the
    /// requested number of bytes. Remote backends return `true` (default) so
    /// that short reads are retried as transient errors. Local backends
    /// override this to return `false`, since short reads at EOF are expected; their failed
    /// on-demand reads are also retried without a wait.
    fn expect_exact_read(&self) -> bool {
        true
    }

    /// Read a range of data from the blob file into the provided buffer.
    ///
    /// For remote backends, a short read is treated as a transient error and
    /// retried. For local backends (`expect_exact_read() == false`), a short
    /// read is returned as-is.
    ///
    /// It will try `BlobBackend::retry_limit()` times at most and return the first successfully
    /// read data.
    fn read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        self.read_with_source(buf, offset, RequestSource::OnDemand)
    }

    /// Read with an explicit request source (on-demand vs prefetch).
    ///
    /// The request source propagates to `BackendContext.request_source`, which
    /// controls the Dragonfly priority header: prefetch gets priority 3 (low),
    /// on-demand gets priority 6 (high).
    fn read_with_source(
        &self,
        buf: &mut [u8],
        offset: u64,
        source: RequestSource,
    ) -> BackendResult<usize> {
        let strict = self.expect_exact_read();
        let mut ctx = BackendContext {
            request_source: source,
            local: !strict,
            ..Default::default()
        };
        let buf_len = buf.len();
        retry_op(self.metrics(), &mut ctx, buf_len, |ctx| {
            let size = self.try_read_ctx(buf, offset, Some(ctx))?;
            if strict && size != buf_len {
                return Err(BackendError::CopyData(StorageError::CacheIndex(
                    std::io::Error::other(format!("expected {} bytes, got {}", buf_len, size)),
                )));
            }
            Ok(size)
        })
    }

    /// Native async variant of [`BlobReader::read_with_source`].
    ///
    /// Backends should override this to perform non-blocking network I/O.
    /// The default keeps existing local/blocking backends working while remote
    /// backends are migrated one by one.
    async fn read_with_source_async(
        &self,
        buf: &mut [u8],
        offset: u64,
        source: RequestSource,
    ) -> BackendResult<usize> {
        self.read_with_source(buf, offset, source)
    }

    /// Read as much as possible data into buffer.
    fn read_all(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        let mut off = 0usize;
        let mut left = buf.len();

        while left > 0 {
            let mut ctx = BackendContext {
                local: !self.expect_exact_read(),
                ..Default::default()
            };
            let current_off = off;
            let cnt = retry_op(self.metrics(), &mut ctx, left, |ctx| {
                self.try_read_ctx(
                    &mut buf[current_off..],
                    offset + current_off as u64,
                    Some(ctx),
                )
            })?;
            if cnt == 0 {
                break;
            }
            off += cnt;
            left -= cnt;
        }

        Ok(off)
    }

    /// Read a range of data from the blob file into the provided buffers.
    ///
    /// Read data of range [offset, offset + max_size) from the blob file, and returns:
    /// - bytes of data read, which may be smaller than max_size
    /// - error code if error happens
    ///
    /// It will try `BlobBackend::retry_limit()` times at most and return the first successfully
    /// read data.
    fn readv(
        &self,
        bufs: &[FileVolatileSlice],
        offset: u64,
        max_size: usize,
    ) -> BackendResult<usize> {
        if bufs.len() == 1 && max_size >= bufs[0].len() {
            // SAFETY: `bufs[0]` is a `FileVolatileSlice` whose creator guarantees `len()` writable
            // bytes for its lifetime; the caller hands it over to be filled by this read and does
            // not access it concurrently.
            let buf = unsafe { std::slice::from_raw_parts_mut(bufs[0].as_ptr(), bufs[0].len()) };
            self.read(buf, offset)
        } else {
            let size = bufs.iter().fold(0usize, move |size, s| size + s.len());
            let size = std::cmp::min(size, max_size);
            let mut data = alloc_buf(size);

            let result = self.read(&mut data, offset)?;
            copyv(&[&data], bufs, 0, result, 0, 0)
                .map(|r| r.0)
                .map_err(BackendError::CopyData)
        }
    }

    /// Start a streaming read from the blob at the given offset.
    ///
    /// When `offset` is 0, backends that support native streaming (like registry)
    /// send the request WITHOUT a Range header, causing Dragonfly dfdaemon to
    /// download and cache the entire blob. The returned reader streams blob data
    /// from that offset to EOF.
    ///
    /// The default implementation returns `Unsupported` — only backends with
    /// native streaming (registry) override this.
    fn try_stream_read(
        &self,
        _offset: u64,
        _ctx: Option<&mut BackendContext>,
    ) -> BackendResult<Box<dyn Read + Send>> {
        Err(BackendError::Unsupported(
            "streaming read not supported by this backend".to_string(),
        ))
    }

    /// Stream-read with an explicit request source (prefetch vs on-demand).
    fn stream_read(
        &self,
        offset: u64,
        source: RequestSource,
    ) -> BackendResult<Box<dyn Read + Send>> {
        let mut ctx = BackendContext {
            request_source: source,
            ..Default::default()
        };
        self.try_stream_read(offset, Some(&mut ctx))
    }

    /// Get metrics object.
    fn metrics(&self) -> &BackendMetrics;

    /// Get maximum number of times to retry when encountering IO errors.
    fn retry_limit(&self) -> u8 {
        0
    }
}

/// Trait to access blob files on backend storages, such as OSS, registry, local fs etc.
pub trait BlobBackend: Send + Sync {
    /// Destroy the `BlobBackend` storage object.
    fn shutdown(&self);

    /// Get metrics object.
    fn metrics(&self) -> &BackendMetrics;

    /// Get a blob reader object to access blob `blob_id`.
    fn get_reader(&self, blob_id: &str) -> BackendResult<Arc<dyn BlobReader>>;
}

/// A buffered reader for `BlobReader` object.
pub struct BlobBufReader {
    buf: AlignedBuf,
    pos: usize,
    len: usize,
    start: u64,
    size: u64,
    reader: Arc<dyn BlobReader>,
}

impl BlobBufReader {
    /// Create a new instance of `BlobBufReader`.
    pub fn new(buf_size: usize, reader: Arc<dyn BlobReader>, start: u64, size: u64) -> Self {
        Self {
            buf: alloc_buf(buf_size),
            pos: 0,
            len: 0,
            start,
            size,
            reader,
        }
    }
}

impl Read for BlobBufReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut sz = self.len;
        if sz == 0 && self.size == 0 {
            // No more data.
            return Ok(0);
        }

        // Refill the buffer.
        if sz == 0 && self.size > 0 {
            let cnt = std::cmp::min(self.buf.len() as u64, self.size) as usize;
            let ret = self
                .reader
                .read(&mut self.buf[..cnt], self.start)
                .map_err(|e| {
                    std::io::Error::other(format!("failed to read data from backend, {:?}", e))
                })?;
            self.start += ret as u64;
            self.size -= ret as u64;
            self.pos = 0;
            self.len = ret;
            sz = ret;
        }
        if self.size != 0 && sz == 0 {
            return Err(std::io::Error::other(
                "unexpected EOF when reading data from backend",
            ));
        }

        let sz = std::cmp::min(sz, buf.len());
        buf[..sz].copy_from_slice(&self.buf[self.pos..self.pos + sz]);
        self.pos += sz;
        self.len -= sz;

        Ok(sz)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_redact_url_strips_credentials() {
        use nydus_api::redact_url;
        assert_eq!(
            redact_url("https://bucket.example.com/blobs/sha256:ab?X-Amz-Signature=sig#frag"),
            "https://bucket.example.com/blobs/sha256:ab"
        );
        assert_eq!(
            redact_url("https://user:pass@registry.example.com/v2/x?token=t"),
            "https://registry.example.com/v2/x"
        );
        assert_eq!(redact_url("http://u@host"), "http://host");
        // An `@` in the path is not userinfo.
        assert_eq!(redact_url("http://host/a@b"), "http://host/a@b");
        assert_eq!(redact_url("/v2/x?sig=1"), "/v2/x");
    }

    use super::*;
    use std::io::Read;

    // Mock BlobReader for testing
    struct MockBlobReader {
        data: Vec<u8>,
        metrics: Arc<BackendMetrics>,
    }

    impl MockBlobReader {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                metrics: BackendMetrics::new("mock", "mock-instance"),
            }
        }
    }

    impl BlobReader for MockBlobReader {
        fn blob_size(&self) -> BackendResult<u64> {
            Ok(self.data.len() as u64)
        }

        fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
            let offset = offset as usize;
            if offset >= self.data.len() {
                return Ok(0);
            }
            let len = std::cmp::min(buf.len(), self.data.len() - offset);
            buf[..len].copy_from_slice(&self.data[offset..offset + len]);
            Ok(len)
        }

        fn metrics(&self) -> &BackendMetrics {
            &self.metrics
        }

        fn retry_limit(&self) -> u8 {
            3
        }
    }

    #[test]
    fn test_backend_error_display() {
        let err = BackendError::Unsupported("test operation".to_string());
        assert_eq!(format!("{}", err), "test operation");

        let err = BackendError::CopyData(StorageError::Unsupported);
        assert!(format!("{}", err).contains("failed to copy data"));
    }

    #[test]
    fn backend_errors_expose_their_cause() {
        // Before these enums were thiserror types they implemented `Display` by hand and no
        // `std::error::Error` at all, so nothing could walk into them: an errno captured at a
        // syscall was unreachable once wrapped. The whole errno channel depends on this.
        let err = BackendError::CopyData(StorageError::CacheIndex(
            std::io::Error::from_raw_os_error(libc::ENOSPC),
        ));

        assert_eq!(nydus_utils::source_errno(&err), Some(libc::ENOSPC));

        // ...and the message is still the one the smoke tests match on.
        assert!(format!("{}", err).contains("failed to copy data"));
    }

    #[test]
    fn test_blob_reader_try_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        let sz = reader.try_read(&mut buf, 0).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![1, 2, 3, 4]);

        let sz = reader.try_read(&mut buf, 4).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_blob_reader_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        let sz = reader.read(&mut buf, 2).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![3, 4, 5, 6]);
    }

    #[test]
    fn test_blob_reader_read_all() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 10];
        let sz = reader.read_all(&mut buf, 0).unwrap();
        assert_eq!(sz, 8);
        assert_eq!(&buf[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn test_blob_reader_blob_size() {
        let data = vec![1, 2, 3, 4, 5];
        let reader = MockBlobReader::new(data);
        assert_eq!(reader.blob_size().unwrap(), 5);
    }

    #[test]
    fn test_blob_reader_retry_limit() {
        let reader = MockBlobReader::new(vec![]);
        assert_eq!(reader.retry_limit(), 3);
    }

    #[test]
    fn test_blob_buf_reader_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(4, reader, 0, 10);

        let mut buf = vec![0u8; 3];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 3);
        assert_eq!(buf, vec![1, 2, 3]);

        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 1);
        assert_eq!(&buf[..1], &[4]);
    }

    #[test]
    fn test_blob_buf_reader_read_eof() {
        let data = vec![1, 2, 3, 4];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(8, reader, 0, 4);

        let mut buf = vec![0u8; 10];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(&buf[..4], &[1, 2, 3, 4]);

        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 0);
    }

    #[test]
    fn test_blob_buf_reader_multiple_refills() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(3, reader, 0, 8);

        let mut buf = vec![0u8; 2];

        // First read
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 2);
        assert_eq!(buf, vec![1, 2]);

        // Second read (still from buffer)
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 1);
        assert_eq!(&buf[..1], &[3]);

        // Third read (refill needed)
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 2);
        assert_eq!(buf, vec![4, 5]);
    }

    #[test]
    fn test_blob_buf_reader_with_offset() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(4, reader, 3, 5);

        let mut buf = vec![0u8; 10];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(&buf[..4], &[4, 5, 6, 7]);
    }

    #[test]
    fn test_backend_context_default() {
        let ctx = BackendContext::default();
        assert!(matches!(ctx.request_source, RequestSource::OnDemand));
        assert!(!ctx.disable_proxy);
        assert!(!ctx.disable_proxy_sdk);
        assert!(!ctx.using_proxy_sdk);
        assert!(ctx.error.is_none());
    }

    #[test]
    fn test_request_source_display() {
        assert_eq!(format!("{}", RequestSource::OnDemand), "ondemand");
        assert_eq!(format!("{}", RequestSource::Prefetch), "prefetch");
    }

    #[test]
    fn test_backend_error_is_proxy_forbidden() {
        let err = BackendError::Unsupported("test".to_string());
        assert!(!err.is_proxy_forbidden());
        assert!(!err.is_proxy_limited());
        assert!(!err.is_proxy_sdk_internal());
    }

    #[test]
    fn test_retry_op_success_on_first_try() {
        let metrics = BackendMetrics::new("test-retry-success", "test");
        let mut ctx = BackendContext::default();

        let result = retry_op(&metrics, &mut ctx, 1024, |_ctx| Ok(42usize));

        assert_eq!(result.unwrap(), 42);
        assert!(ctx.error.is_none());
    }

    #[test]
    fn test_retry_op_retries_on_failure() {
        let metrics = BackendMetrics::new("test-retry-fail", "test");
        let mut ctx = BackendContext::default();

        let mut attempt = 0;
        let result = retry_op(&metrics, &mut ctx, 1024, |_ctx| {
            attempt += 1;
            if attempt < 3 {
                Err(BackendError::Unsupported(format!("attempt {}", attempt)))
            } else {
                Ok(99usize)
            }
        });

        assert_eq!(result.unwrap(), 99);
        assert_eq!(attempt, 3);
    }

    /// Without a proxy, readers that met a brief outage must not queue behind the limiter that
    /// protects the origin from proxy fallbacks: it would release them one per second.
    #[test]
    fn test_retry_op_readers_recover_together_after_an_outage() {
        const READERS: u32 = 8;
        let start = std::time::Instant::now();
        // Shorter than the shortest sum of the three waits, so every reader outlasts it.
        let outage = Duration::from_millis(500);

        let results: Vec<_> = std::thread::scope(|s| {
            let readers: Vec<_> = (0..READERS)
                .map(|_| {
                    s.spawn(|| {
                        let metrics = BackendMetrics::new("test-retry-outage", "test");
                        let mut ctx = BackendContext::default();
                        retry_op(&metrics, &mut ctx, 1024, |_ctx| {
                            if start.elapsed() < outage {
                                return Err(BackendError::Unsupported("outage".to_string()));
                            }
                            Ok(1024usize)
                        })
                    })
                })
                .collect();
            readers.into_iter().map(|r| r.join().unwrap()).collect()
        });

        // The longest wait that starts within the outage is the third one, 4 s. The limiter
        // would need READERS - 1 = 7 s.
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(6),
            "readers took {elapsed:?} to recover from an outage of {outage:?}"
        );
        assert!(results.iter().all(|r| r.is_ok()), "{results:?}");
    }

    #[test]
    fn test_retry_op_limits_the_fallback_from_a_proxy() {
        const READERS: u32 = 3;
        let start = std::time::Instant::now();

        std::thread::scope(|s| {
            for _ in 0..READERS {
                s.spawn(|| {
                    let metrics = BackendMetrics::new("test-retry-proxy-fallback", "test");
                    let mut ctx = BackendContext::default();
                    let result = retry_op(&metrics, &mut ctx, 1024, |ctx| {
                        ctx.using_proxy = !ctx.disable_proxy;
                        if ctx.using_proxy {
                            return Err(BackendError::Unsupported("proxy down".to_string()));
                        }
                        Ok(1024usize)
                    });
                    assert_eq!(result.unwrap(), 1024);
                });
            }
        });

        // The limiter holds at most one token, so every further reader waits a second.
        assert!(start.elapsed() >= Duration::from_secs(1) * (READERS - 1));
    }

    /// A proxy that rate-limits the second attempt must not get the last one: the origin does.
    #[test]
    #[cfg(all(feature = "backend-dragonfly-proxy", feature = "backend-registry"))]
    fn test_retry_op_last_retry_after_a_failed_fallback_goes_to_the_origin() {
        let metrics = BackendMetrics::new("test-retry-failed-fallback", "test");
        let mut ctx = BackendContext::default();

        let mut direct = Vec::new();
        let result: BackendResult<usize> = retry_op(&metrics, &mut ctx, 1024, |ctx| {
            ctx.using_proxy = !ctx.disable_proxy;
            direct.push(ctx.disable_proxy);
            if direct.len() == 2 {
                return Err(BackendError::Request(self::request::RequestError::Proxy(
                    self::proxy::ProxyError::TooManyRequests("busy".to_string()),
                )));
            }
            Err(BackendError::Unsupported("down".to_string()))
        });

        assert!(result.is_err());
        assert_eq!(direct, [false, false, true, true]);
    }

    #[test]
    fn test_retry_op_local_backend_fails_without_waiting() {
        let metrics = BackendMetrics::new("test-retry-local", "test");
        let mut ctx = BackendContext {
            local: true,
            ..Default::default()
        };
        let start = std::time::Instant::now();

        let mut attempt = 0;
        let result: BackendResult<usize> = retry_op(&metrics, &mut ctx, 1024, |_ctx| {
            attempt += 1;
            Err(BackendError::Unsupported("bad disk".to_string()))
        });

        assert!(result.is_err());
        assert_eq!(attempt, 4);
        // The shortest wait before the third retry alone is 400 ms.
        assert!(start.elapsed() < Duration::from_millis(400));
    }

    #[test]
    #[cfg(feature = "backend-registry")]
    fn test_retry_op_does_not_retry_a_shut_down_connection() {
        let metrics = BackendMetrics::new("test-retry-disconnected", "test");
        let mut ctx = BackendContext::default();

        let mut attempt = 0;
        let result: BackendResult<usize> = retry_op(&metrics, &mut ctx, 1024, |_ctx| {
            attempt += 1;
            Err(BackendError::Registry(
                self::registry::RegistryBackendError::Request(
                    self::connection::ConnectionError::Disconnected,
                ),
            ))
        });

        assert!(result.unwrap_err().is_disconnected());
        assert_eq!(attempt, 1);
        assert!(!BackendError::Unsupported("test".to_string()).is_disconnected());
    }

    /// A refusal is retried once without a proxy, and through a proxy like any other failure.
    #[test]
    #[cfg(feature = "backend-registry")]
    fn test_retry_op_retries_a_refusal_once() {
        use self::connection::ConnectionError;
        use http::StatusCode;

        for (status, using_proxy, attempts) in [
            (StatusCode::UNAUTHORIZED, false, 2),
            (StatusCode::FORBIDDEN, false, 2),
            (StatusCode::FORBIDDEN, true, 4),
        ] {
            let metrics = BackendMetrics::new("test-retry-refused", "test");
            let mut ctx = BackendContext::default();

            let mut attempt = 0;
            let result: BackendResult<usize> = retry_op(&metrics, &mut ctx, 1024, |ctx| {
                attempt += 1;
                ctx.using_proxy = using_proxy && !ctx.disable_proxy;
                Err(BackendError::Registry(
                    self::registry::RegistryBackendError::Request(ConnectionError::from_status(
                        status,
                        "refused".to_string(),
                    )),
                ))
            });

            assert!(result.unwrap_err().is_access_denied());
            assert_eq!(attempt, attempts, "{status}, proxy: {using_proxy}");
        }
    }

    #[test]
    fn test_retry_op_prefetch_fewer_retries() {
        let metrics = BackendMetrics::new("test-retry-prefetch", "test");
        let mut ctx = BackendContext {
            request_source: RequestSource::Prefetch,
            ..Default::default()
        };

        let mut attempt = 0;
        let result: BackendResult<usize> = retry_op(&metrics, &mut ctx, 1024, |_ctx| {
            attempt += 1;
            Err(BackendError::Unsupported(format!("attempt {}", attempt)))
        });

        assert!(result.is_err());
        // Prefetch gets 1 retry (initial attempt + 1 retry = 2 attempts max)
        assert!(attempt <= 2);
    }

    #[test]
    fn test_blob_reader_try_read_ctx_default() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        // With None context, should delegate to try_read
        let sz = reader.try_read_ctx(&mut buf, 0, None).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![1, 2, 3, 4]);

        // With Some context, should also work (default impl ignores context)
        let mut ctx = BackendContext::default();
        let sz = reader.try_read_ctx(&mut buf, 4, Some(&mut ctx)).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_read_with_source_propagates_request_source() {
        let data = vec![10u8; 16];
        let reader = MockBlobReader::new(data);

        // read() should default to OnDemand
        let mut buf = vec![0u8; 4];
        let sz = reader.read(&mut buf, 0).unwrap();
        assert_eq!(sz, 4);

        // read_with_source() with Prefetch
        let mut buf = vec![0u8; 4];
        let sz = reader
            .read_with_source(&mut buf, 0, RequestSource::Prefetch)
            .unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![10, 10, 10, 10]);

        // read_with_source() with OnDemand
        let mut buf = vec![0u8; 8];
        let sz = reader
            .read_with_source(&mut buf, 0, RequestSource::OnDemand)
            .unwrap();
        assert_eq!(sz, 8);
    }
}
