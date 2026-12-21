// Copyright 2022 Alibaba Cloud. All rights reserved.
// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::convert::{TryFrom, TryInto};
use std::fs;
use std::io;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

/// A secret configuration string, such as a credential or an encryption key.
///
/// `Debug` and `Display` print a placeholder, so structs holding one keep a derived `Debug`
/// that is safe to log. The value is read only through [`RedactedString::expose`], which
/// marks every place a secret leaves the wrapper. Serializes as the plain string.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RedactedString(String);

impl RedactedString {
    const PLACEHOLDER: &'static str = "[REDACTED]";

    /// Wrap a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret is empty, i.e. not configured.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::PLACEHOLDER)
    }
}

impl std::fmt::Display for RedactedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::PLACEHOLDER)
    }
}

/// `url` without userinfo, query or fragment, for logs and error messages.
///
/// Presigned blob URLs (S3, GCS, Azure, CloudFront) carry the signature or token that
/// grants the blob in the query, and a `user:password@host` URL carries it in the
/// authority; neither may reach a log.
pub fn redact_url(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let url = &url[..end];
    let Some(scheme_end) = url.find("://").map(|i| i + 3) else {
        return url.to_string();
    };
    let authority_end = url[scheme_end..]
        .find('/')
        .map_or(url.len(), |i| scheme_end + i);
    match url[scheme_end..authority_end].rfind('@') {
        Some(at) => format!("{}{}", &url[..scheme_end], &url[scheme_end + at + 1..]),
        None => url.to_string(),
    }
}

/// Maximum size accepted for a configuration file.
pub const MAX_CONFIG_FILE_SIZE: u64 = 0x100000;

/// Errors reported while loading, parsing or querying a nydus configuration.
///
/// Configuration handling used to speak `std::io::Error`, which forced every failure into an
/// `ErrorKind` that described none of them ("invalid input" for a missing section, for an
/// unsupported backend type and for a malformed document alike) and discarded the detail that
/// makes a bad config actionable. Each variant below carries the field it is about.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A configuration section the caller needs is not present.
    #[error("missing configuration section `{0}`")]
    Missing(&'static str),

    /// A configuration field carries a value that cannot be acted on.
    #[error("invalid value `{value}` for `{field}`: {reason}")]
    InvalidValue {
        /// Dotted path of the offending field, e.g. `cache.type`.
        field: &'static str,
        /// The value as configured.
        value: String,
        /// What was expected instead.
        reason: String,
    },

    /// The document parsed, but does not describe a usable configuration.
    #[error("`{0}` configuration failed validation")]
    Invalid(&'static str),

    /// The text is not a valid document in any of the supported formats.
    #[error("failed to parse `{0}` configuration: not valid JSON, YAML or TOML")]
    Unparsable(&'static str),

    /// An embedded document could not be deserialized into the expected shape.
    ///
    /// The source error is repeated in the message on purpose: it carries the line and column,
    /// and callers that only print `Display` (rather than walking the chain) would lose it.
    #[error("failed to deserialize configuration: {0}")]
    Deserialize(#[from] serde_json::Error),

    /// The configuration names a backend or cache type that is not implemented.
    #[error("unsupported {kind} type `{name}`")]
    Unsupported {
        /// What is unsupported, e.g. `backend` or `cache`.
        kind: &'static str,
        /// The type name as configured.
        name: String,
    },

    /// A configuration file could not be read.
    #[error("failed to access configuration path `{path}`: {source}")]
    Io {
        /// The path that could not be read.
        path: String,
        /// The underlying OS error.
        #[source]
        source: io::Error,
    },

    /// A configuration file exceeds [`MAX_CONFIG_FILE_SIZE`].
    #[error("configuration file `{path}` is {size} bytes, over the {limit} byte limit")]
    TooLarge {
        /// The offending path.
        path: String,
        /// Its size in bytes.
        size: u64,
        /// The accepted maximum.
        limit: u64,
    },
}

impl ConfigError {
    /// Build a [`ConfigError::Io`] for `path`.
    fn io(path: &Path, source: io::Error) -> Self {
        ConfigError::Io {
            path: path.display().to_string(),
            source,
        }
    }
}

/// Compatibility conversion for callers still pinned to `std::io::Error`.
///
/// Temporary: it exists so that dependents which have not been migrated yet keep compiling, and
/// is removed once none are left. The `ErrorKind` of an underlying OS error is preserved so that
/// callers branching on `NotFound`/`PermissionDenied` from a config-file stat keep working; the
/// `ConfigError` travels along as the payload, so the message survives the conversion.
impl From<ConfigError> for io::Error {
    fn from(e: ConfigError) -> Self {
        let kind = match &e {
            ConfigError::Io { source, .. } => source.kind(),
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e)
    }
}

/// Result of a configuration operation.
pub type ConfigResult<T> = std::result::Result<T, ConfigError>;

/// Read a configuration file, rejecting anything over [`MAX_CONFIG_FILE_SIZE`].
///
/// The size check exists because the content is parsed three times over (JSON, YAML, TOML) by the
/// `FromStr` impls below, so an oversized file is expensive well before it is rejected.
fn read_config_file(path: &Path) -> ConfigResult<String> {
    let md = fs::metadata(path).map_err(|e| ConfigError::io(path, e))?;
    if md.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ConfigError::TooLarge {
            path: path.display().to_string(),
            size: md.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    fs::read_to_string(path).map_err(|e| ConfigError::io(path, e))
}

/// Configuration file format version 2, supporting JSON, TOML and YAML.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConfigV2 {
    /// Configuration file format version number, must be 2.
    pub version: u32,
    /// Identifier for the instance.
    #[serde(default)]
    pub id: String,
    /// Configuration information for storage backend.
    pub backend: Option<BackendConfigV2>,
    /// Configuration for external storage backends, order insensitivity.
    #[serde(default)]
    pub external_backends: Vec<ExternalBackendConfig>,
    /// Configuration information for local cache system.
    pub cache: Option<CacheConfigV2>,
    /// Configuration information for RAFS filesystem.
    pub rafs: Option<RafsConfigV2>,
    /// Overlay configuration information for the instance.
    pub overlay: Option<OverlayConfig>,
    /// How read-only metadata files are loaded into memory.
    #[serde(default, skip_serializing_if = "MetadataSource::is_default")]
    pub metadata_source: MetadataSource,
    /// Internal runtime configuration.
    #[serde(skip)]
    pub internal: ConfigV2Internal,
}

impl Default for ConfigV2 {
    fn default() -> Self {
        ConfigV2 {
            version: 2,
            id: String::new(),
            backend: None,
            external_backends: Vec::new(),
            cache: None,
            rafs: None,
            overlay: None,
            metadata_source: MetadataSource::default(),
            internal: ConfigV2Internal::default(),
        }
    }
}

impl ConfigV2 {
    /// Create a new instance of `ConfigV2` object.
    pub fn new(id: &str) -> Self {
        ConfigV2 {
            version: 2,
            id: id.to_string(),
            backend: None,
            external_backends: Vec::new(),
            cache: None,
            rafs: None,
            overlay: None,
            metadata_source: MetadataSource::default(),
            internal: ConfigV2Internal::default(),
        }
    }

    /// Create a new configuration object for `backend-localfs` and `filecache`.
    pub fn new_localfs(id: &str, dir: &str) -> ConfigResult<Self> {
        let content = format!(
            r#"
        version = 2
        id = "{}"
        backend.type = "localfs"
        backend.localfs.dir = "{}"
        cache.type = "filecache"
        cache.compressed = false
        cache.validate = false
        cache.filecache.work_dir = "{}"
        "#,
            id, dir, dir
        );

        Self::from_str(&content)
    }

    /// Read configuration information from a file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> ConfigResult<Self> {
        let content = read_config_file(path.as_ref())?;
        Self::from_str(&content)
    }

    /// Validate the configuration object.
    pub fn validate(&self) -> bool {
        if self.version != 2 {
            return false;
        }
        if let Some(backend_cfg) = self.backend.as_ref()
            && !backend_cfg.validate()
        {
            return false;
        }
        if let Some(cache_cfg) = self.cache.as_ref()
            && !cache_cfg.validate()
        {
            return false;
        }
        if let Some(rafs_cfg) = self.rafs.as_ref()
            && !rafs_cfg.validate()
        {
            return false;
        }

        true
    }

    /// Get configuration information for storage backend.
    pub fn get_backend_config(&self) -> ConfigResult<&BackendConfigV2> {
        self.backend.as_ref().ok_or(ConfigError::Missing("backend"))
    }

    /// Get configuration information for cache subsystem.
    pub fn get_cache_config(&self) -> ConfigResult<&CacheConfigV2> {
        self.cache.as_ref().ok_or(ConfigError::Missing("cache"))
    }

    /// Get cache working directory.
    pub fn get_cache_working_directory(&self) -> ConfigResult<String> {
        let cache = self.get_cache_config()?;
        if cache.is_filecache() {
            if let Some(c) = cache.file_cache.as_ref() {
                return Ok(c.work_dir.clone());
            }
        } else if cache.is_fanotify()
            && let Some(c) = cache.fanotify.as_ref()
        {
            return Ok(c.work_dir.clone());
        }

        Err(ConfigError::Missing("cache work directory"))
    }

    /// Get configuration information for RAFS filesystem.
    pub fn get_rafs_config(&self) -> ConfigResult<&RafsConfigV2> {
        self.rafs.as_ref().ok_or(ConfigError::Missing("rafs"))
    }

    /// Clone the object with all secrets removed.
    pub fn clone_without_secrets(&self) -> Self {
        let mut cfg = self.clone();

        // A proxy URL may carry `user:password@`.
        let redact_proxy = |proxy: &mut ProxyConfig| {
            proxy.url = redact_url(&proxy.url);
            proxy.ping_url = redact_url(&proxy.ping_url);
        };
        if let Some(backend_cfg) = cfg.backend.as_mut() {
            if let Some(oss_cfg) = backend_cfg.oss.as_mut() {
                oss_cfg.access_key_id = String::new();
                oss_cfg.access_key_secret = RedactedString::default();
                redact_proxy(&mut oss_cfg.proxy);
            }
            if let Some(registry_cfg) = backend_cfg.registry.as_mut() {
                registry_cfg.auth = None;
                registry_cfg.registry_token = None;
                redact_proxy(&mut registry_cfg.proxy);
            }
            if let Some(s3_cfg) = backend_cfg.s3.as_mut() {
                s3_cfg.access_key_id = String::new();
                s3_cfg.access_key_secret = RedactedString::default();
                redact_proxy(&mut s3_cfg.proxy);
            }
            if let Some(http_proxy_cfg) = backend_cfg.http_proxy.as_mut() {
                redact_proxy(&mut http_proxy_cfg.proxy);
            }
        }
        if let Some(cache_cfg) = cfg.cache.as_mut()
            && let Some(file_cache_cfg) = cache_cfg.file_cache.as_mut()
        {
            file_cache_cfg.encryption_key = RedactedString::default();
        }
        for external_backend in cfg.external_backends.iter_mut() {
            redact_sensitive_map(&mut external_backend.patch);
            redact_sensitive_map(&mut external_backend.config);
        }

        cfg
    }

    /// Check whether chunk digest validation is enabled or not.
    pub fn is_chunk_validation_enabled(&self) -> bool {
        let mut validation = if let Some(cache) = &self.cache {
            cache.cache_validate
        } else {
            false
        };
        if let Some(rafs) = &self.rafs
            && rafs.validate
        {
            validation = true;
        }

        validation
    }

    /// Check whether fanotify pre-content cache is enabled.
    pub fn is_fanotify_cache(&self) -> bool {
        if let Some(cache) = self.cache.as_ref() {
            cache.fanotify.is_some()
        } else {
            false
        }
    }

    /// Fill authorization for registry backend.
    pub fn update_registry_auth_info(&mut self, auth: &Option<String>) {
        if let Some(auth) = auth
            && let Some(backend) = self.backend.as_mut()
            && let Some(registry) = backend.registry.as_mut()
        {
            registry.auth = Some(RedactedString::new(auth.as_str()));
        }
    }
}

impl FromStr for ConfigV2 {
    type Err = ConfigError;

    fn from_str(s: &str) -> ConfigResult<ConfigV2> {
        if let Ok(v) = serde_json::from_str::<ConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("ConfigV2"))
            };
        }
        if let Ok(v) = serde_yaml::from_str::<ConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("ConfigV2"))
            };
        }
        if let Ok(v) = toml::from_str::<ConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("ConfigV2"))
            };
        }
        if let Ok(v) = serde_json::from_str::<RafsConfig>(s)
            && let Ok(v) = ConfigV2::try_from(v)
            && v.validate()
        {
            return Ok(v);
        }
        if let Ok(v) = serde_yaml::from_str::<RafsConfig>(s)
            && let Ok(v) = ConfigV2::try_from(v)
            && v.validate()
        {
            return Ok(v);
        }
        Err(ConfigError::Unparsable("ConfigV2"))
    }
}

/// Configuration information for storage backend.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackendConfigV2 {
    /// Type of storage backend.
    #[serde(rename = "type")]
    pub backend_type: String,
    /// Configuration for local disk backend.
    pub localdisk: Option<LocalDiskConfig>,
    /// Configuration for local filesystem backend.
    pub localfs: Option<LocalFsConfig>,
    /// Configuration for OSS backend.
    pub oss: Option<OssConfig>,
    /// Configuration for S3 backend.
    pub s3: Option<S3Config>,
    /// Configuration for container registry backend.
    pub registry: Option<RegistryConfig>,
    /// Configuration for local http proxy.
    #[serde(rename = "http-proxy")]
    pub http_proxy: Option<HttpProxyConfig>,
}

impl BackendConfigV2 {
    /// Validate storage backend configuration.
    pub fn validate(&self) -> bool {
        match self.backend_type.as_str() {
            "localdisk" => match self.localdisk.as_ref() {
                Some(v) => {
                    if v.device_path.is_empty() {
                        return false;
                    }
                }
                None => return false,
            },
            "localfs" => match self.localfs.as_ref() {
                Some(v) => {
                    if v.blob_file.is_empty() && v.dir.is_empty() {
                        return false;
                    }
                }
                None => return false,
            },
            "oss" => match self.oss.as_ref() {
                Some(v) => {
                    if v.endpoint.is_empty() || v.bucket_name.is_empty() {
                        return false;
                    }
                }
                None => return false,
            },
            "s3" => match self.s3.as_ref() {
                Some(v) => {
                    if v.region.is_empty() || v.bucket_name.is_empty() {
                        return false;
                    }
                }
                None => return false,
            },
            "registry" => match self.registry.as_ref() {
                Some(v) => {
                    if v.host.is_empty() || v.repo.is_empty() {
                        return false;
                    }
                }
                None => return false,
            },

            "http-proxy" => match self.http_proxy.as_ref() {
                Some(v) => {
                    let is_valid_unix_socket_path = |path: &str| {
                        let path = Path::new(path);
                        path.is_absolute() && path.exists()
                    };
                    if v.addr.is_empty()
                        || !(v.addr.starts_with("http://")
                            || v.addr.starts_with("https://")
                            || is_valid_unix_socket_path(&v.addr))
                    {
                        return false;
                    }

                    // check if v.path is valid url path format
                    if Path::new(&v.path).join("any_blob_id").to_str().is_none() {
                        return false;
                    }
                }
                None => return false,
            },
            _ => return false,
        }

        true
    }

    /// Report that `backend.type` is not the one the caller asked for.
    fn wrong_backend_type(&self, expected: &'static str) -> ConfigError {
        ConfigError::InvalidValue {
            field: "backend.type",
            value: self.backend_type.clone(),
            reason: format!("expected `{}`", expected),
        }
    }

    /// Get configuration information for localdisk
    pub fn get_localdisk_config(&self) -> ConfigResult<&LocalDiskConfig> {
        if self.backend_type != "localdisk" {
            Err(self.wrong_backend_type("localdisk"))
        } else {
            self.localdisk
                .as_ref()
                .ok_or(ConfigError::Missing("backend.localdisk"))
        }
    }

    /// Get configuration information for localfs
    pub fn get_localfs_config(&self) -> ConfigResult<&LocalFsConfig> {
        if self.backend_type != "localfs" {
            Err(self.wrong_backend_type("localfs"))
        } else {
            self.localfs
                .as_ref()
                .ok_or(ConfigError::Missing("backend.localfs"))
        }
    }

    /// Get configuration information for OSS
    pub fn get_oss_config(&self) -> ConfigResult<&OssConfig> {
        if self.backend_type != "oss" {
            Err(self.wrong_backend_type("oss"))
        } else {
            self.oss.as_ref().ok_or(ConfigError::Missing("backend.oss"))
        }
    }

    /// Get configuration information for S3
    pub fn get_s3_config(&self) -> ConfigResult<&S3Config> {
        if self.backend_type != "s3" {
            Err(self.wrong_backend_type("s3"))
        } else {
            self.s3.as_ref().ok_or(ConfigError::Missing("backend.s3"))
        }
    }

    /// Get configuration information for Registry
    pub fn get_registry_config(&self) -> ConfigResult<&RegistryConfig> {
        if self.backend_type != "registry" {
            Err(self.wrong_backend_type("registry"))
        } else {
            self.registry
                .as_ref()
                .ok_or(ConfigError::Missing("backend.registry"))
        }
    }

    /// Get configuration information for http proxy
    pub fn get_http_proxy_config(&self) -> ConfigResult<&HttpProxyConfig> {
        if self.backend_type != "http-proxy" {
            Err(self.wrong_backend_type("http-proxy"))
        } else {
            self.http_proxy
                .as_ref()
                .ok_or(ConfigError::Missing("backend.http-proxy"))
        }
    }
}

/// Configuration information for localdisk storage backend.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocalDiskConfig {
    /// Mounted block device path or original localdisk image file path.
    #[serde(default)]
    pub device_path: String,
    /// Disable discover blob objects by scanning GPT table.
    #[serde(default)]
    pub disable_gpt: bool,
}

/// Configuration information for localfs storage backend.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocalFsConfig {
    /// Blob file to access.
    #[serde(default)]
    pub blob_file: String,
    /// Dir to hold blob files. Used when 'blob_file' is not specified.
    #[serde(default)]
    pub dir: String,
    /// Alternative dirs to search for blobs.
    #[serde(default)]
    pub alt_dirs: Vec<String>,
}

/// OSS configuration information to access blobs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OssConfig {
    /// Oss http scheme, either 'http' or 'https'
    #[serde(default = "default_http_scheme")]
    pub scheme: String,
    /// Oss endpoint
    pub endpoint: String,
    /// Oss bucket name
    pub bucket_name: String,
    /// Prefix object_prefix to OSS object key, for example the simulation of subdirectory:
    /// - object_key: sha256:xxx
    /// - object_prefix: nydus/
    /// - object_key with object_prefix: nydus/sha256:xxx
    #[serde(default)]
    pub object_prefix: String,
    /// Oss access key
    #[serde(default)]
    pub access_key_id: String,
    /// Oss secret
    #[serde(default)]
    pub access_key_secret: RedactedString,
    /// Skip SSL certificate validation for HTTPS scheme.
    #[serde(default)]
    pub skip_verify: bool,
    /// Paths to PEM-encoded CA certificate files to trust in addition to the system CA store.
    #[serde(default)]
    pub ca_cert_files: Vec<String>,
    /// Drop the read request once http request timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub timeout: u32,
    /// Drop the read request once http connection timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub connect_timeout: u32,
    /// Retry count when read request failed.
    #[serde(default)]
    pub retry_limit: u8,
    /// Enable HTTP proxy for the read request.
    #[serde(default)]
    pub proxy: ProxyConfig,
}

/// S3 configuration information to access blobs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct S3Config {
    /// S3 http scheme, either 'http' or 'https'
    #[serde(default = "default_http_scheme")]
    pub scheme: String,
    /// S3 endpoint
    pub endpoint: String,
    /// S3 region
    pub region: String,
    /// S3 bucket name
    pub bucket_name: String,
    /// Prefix object_prefix to S3 object key, for example the simulation of subdirectory:
    /// - object_key: sha256:xxx
    /// - object_prefix: nydus/
    /// - object_key with object_prefix: nydus/sha256:xxx
    #[serde(default)]
    pub object_prefix: String,
    /// S3 access key
    #[serde(default)]
    pub access_key_id: String,
    /// S3 secret
    #[serde(default)]
    pub access_key_secret: RedactedString,
    /// Skip SSL certificate validation for HTTPS scheme.
    #[serde(default)]
    pub skip_verify: bool,
    /// Paths to PEM-encoded CA certificate files to trust in addition to the system CA store.
    #[serde(default)]
    pub ca_cert_files: Vec<String>,
    /// Drop the read request once http request timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub timeout: u32,
    /// Drop the read request once http connection timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub connect_timeout: u32,
    /// Retry count when read request failed.
    #[serde(default)]
    pub retry_limit: u8,
    /// Enable HTTP proxy for the read request.
    #[serde(default)]
    pub proxy: ProxyConfig,
}

/// Http proxy configuration information to access blobs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct HttpProxyConfig {
    /// Address of http proxy server, like `http://xxx.xxx` or `https://xxx.xxx` or `/path/to/unix.sock`.
    pub addr: String,
    /// Path to access the blobs, like `/<_namespace>/<_repo>/blobs`.
    /// If the http proxy server is over unix socket, this field will be ignored.
    #[serde(default)]
    pub path: String,
    /// Skip SSL certificate validation for HTTPS scheme.
    #[serde(default)]
    pub skip_verify: bool,
    /// Paths to PEM-encoded CA certificate files to trust in addition to the system CA store.
    #[serde(default)]
    pub ca_cert_files: Vec<String>,
    /// Drop the read request once http request timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub timeout: u32,
    /// Drop the read request once http connection timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub connect_timeout: u32,
    /// Retry count when read request failed.
    #[serde(default)]
    pub retry_limit: u8,
    /// Enable HTTP proxy for the read request.
    #[serde(default)]
    pub proxy: ProxyConfig,
}

/// Container registry configuration information to access blobs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryConfig {
    /// Registry http scheme, either 'http' or 'https'
    #[serde(default = "default_http_scheme")]
    pub scheme: String,
    /// Registry url host
    pub host: String,
    /// Registry image name, like 'library/ubuntu'
    pub repo: String,
    /// Base64_encoded(username:password), the field should be sent to registry auth server to get a bearer token.
    #[serde(default)]
    pub auth: Option<RedactedString>,
    /// Skip SSL certificate validation for HTTPS scheme.
    /// When true, also allows automatic HTTPS-to-HTTP fallback on TLS errors.
    #[serde(default)]
    pub skip_verify: bool,
    /// Paths to PEM-encoded CA certificate files to trust in addition to the system CA store.
    #[serde(default)]
    pub ca_cert_files: Vec<String>,
    /// Drop the read request once http request timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub timeout: u32,
    /// Drop the read request once http connection timeout, in seconds.
    #[serde(default = "default_http_timeout")]
    pub connect_timeout: u32,
    /// Retry count when read request failed.
    #[serde(default)]
    pub retry_limit: u8,
    /// The field is a bearer token to be sent to registry to authorize registry requests.
    #[serde(default)]
    pub registry_token: Option<RedactedString>,
    /// The http scheme to access blobs. It is used to workaround some P2P subsystem
    /// that requires a different scheme than the registry.
    #[serde(default)]
    pub blob_url_scheme: String,
    /// Redirect blob access to a different host regardless of the one specified in 'host'.
    #[serde(default)]
    pub blob_redirected_host: String,
    /// Enable HTTP proxy for the read request.
    #[serde(default)]
    pub proxy: ProxyConfig,
}

/// Configuration information for blob cache manager.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CacheConfigV2 {
    /// Type of blob cache: "blobcache", "filecache" or "dummy"
    #[serde(default, rename = "type")]
    pub cache_type: String,
    /// Whether the data from the cache is compressed, not used anymore.
    #[serde(default, rename = "compressed")]
    pub cache_compressed: bool,
    /// Whether to validate data read from the cache.
    #[serde(default, rename = "validate")]
    pub cache_validate: bool,
    /// Configuration for blob level prefetch.
    #[serde(default)]
    pub prefetch: PrefetchConfigV2,
    /// Configuration information for file cache
    #[serde(rename = "filecache")]
    pub file_cache: Option<FileCacheConfig>,
    #[serde(rename = "fanotify")]
    /// Configuration information for fanotify pre-content hooks
    pub fanotify: Option<FanotifyConfig>,
}

impl CacheConfigV2 {
    /// Validate cache configuration information.
    pub fn validate(&self) -> bool {
        match self.cache_type.as_str() {
            "blobcache" | "filecache" => {
                if let Some(c) = self.file_cache.as_ref() {
                    if c.work_dir.is_empty() {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            "" | "dummycache" => {}
            "fanotify" => {
                if let Some(c) = self.fanotify.as_ref() {
                    // Only `work_dir` is part of the blob-cache entry; the EROFS `mountpoint` is a
                    // daemon-level mount target supplied separately to `FanotifyHandler` (via the
                    // `--fanotify-mountpoint` CLI flag), so it is optional here.
                    if c.work_dir.is_empty() {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            _ => return false,
        }

        if self
            .file_cache
            .as_ref()
            .is_some_and(|c| c.pending_fill_timeout().is_err() || c.reopen_timeout().is_err())
        {
            return false;
        }

        if self.prefetch.enable {
            if self.prefetch.batch_size > 0x10000000 {
                return false;
            }
            if self.prefetch.threads_count == 0 || self.prefetch.threads_count > 1024 {
                return false;
            }
        }

        true
    }

    /// Check whether the cache type is `filecache`
    pub fn is_filecache(&self) -> bool {
        self.cache_type == "blobcache" || self.cache_type == "filecache"
    }

    /// Get configuration information for file cache.
    pub fn get_filecache_config(&self) -> ConfigResult<&FileCacheConfig> {
        // `fanotify` reuses the file-cache backing store, so it also exposes a `FileCacheConfig`.
        if self.is_filecache() || self.is_fanotify() {
            self.file_cache
                .as_ref()
                .ok_or(ConfigError::Missing("cache.filecache"))
        } else {
            Err(self.wrong_cache_type("`filecache` or `fanotify`"))
        }
    }

    /// Check whether the cache type is `fanotify`
    pub fn is_fanotify(&self) -> bool {
        self.cache_type == "fanotify"
    }

    /// Get configuration information for fanotify.
    pub fn get_fanotify_config(&self) -> ConfigResult<&FanotifyConfig> {
        if self.is_fanotify() {
            self.fanotify
                .as_ref()
                .ok_or(ConfigError::Missing("cache.fanotify"))
        } else {
            Err(self.wrong_cache_type("`fanotify`"))
        }
    }

    /// Report that `cache.type` is not the one the caller asked for.
    fn wrong_cache_type(&self, expected: &'static str) -> ConfigError {
        ConfigError::InvalidValue {
            field: "cache.type",
            value: self.cache_type.clone(),
            reason: format!("expected {}", expected),
        }
    }
}

/// Configuration information for file cache.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileCacheConfig {
    /// Working directory to store state and cached files.
    #[serde(default = "default_work_dir")]
    pub work_dir: String,
    /// Deprecated: disable index mapping, keep it as false when possible.
    #[serde(default)]
    pub disable_indexed_map: bool,
    /// Enable encryption data written to the cache file.
    #[serde(default)]
    pub enable_encryption: bool,
    /// Enable convergent encryption for chunk deduplication.
    #[serde(default)]
    pub enable_convergent_encryption: bool,
    /// Key for data encryption, a heximal representation of [u8; 32].
    #[serde(default)]
    pub encryption_key: RedactedString,
    /// Cache directories of other images to borrow chunk data from, each a path with one `*`
    /// component, such as `<cache dir>/*`. A borrowed chunk is checked against this
    /// cache's own digest before use. Empty turns borrowing off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub borrow_from: Vec<String>,
    /// Seconds a read waits for other readers' fills of the chunks it needs before it fails,
    /// one deadline per run of adjacent chunks the read covers, so a read spanning several runs
    /// can wait that long for each; 1 to [MAX_PENDING_FILL_TIMEOUT_SECS], unset is 120. A longer
    /// wait lets a slow link finish a large fill instead of failing its other readers, but on the
    /// fanotify path such a reader stays blocked in the kernel that long when the backend stalls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_fill_timeout_secs: Option<u64>,
    /// Seconds reopening a cache file through a private fanotify group, for descriptors that
    /// raise no fanotify events, may take before it fails with `ETIMEDOUT`; 1 to
    /// [MAX_REOPEN_TIMEOUT_SECS], unset is [DEFAULT_REOPEN_TIMEOUT_SECS]. It bounds the reopen of
    /// every blob cache file when a fanotify daemon starts or takes over a group, and the first
    /// open of a lender's cache file. Raise it when opens on the cache filesystem are slow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reopen_timeout_secs: Option<u64>,
}

/// The longest `pending_fill_timeout_secs` accepted: an hour.
pub const MAX_PENDING_FILL_TIMEOUT_SECS: u64 = 3600;

/// The reopen wait when `reopen_timeout_secs` is unset.
pub const DEFAULT_REOPEN_TIMEOUT_SECS: u64 = 10;

/// The longest `reopen_timeout_secs` accepted: an hour.
pub const MAX_REOPEN_TIMEOUT_SECS: u64 = 3600;

impl FileCacheConfig {
    /// Get the working directory.
    pub fn get_work_dir(&self) -> ConfigResult<&str> {
        ensure_work_dir(&self.work_dir, "cache.filecache.work_dir")
    }

    /// The configured wait for other readers' fills, `None` for the default.
    pub fn pending_fill_timeout(&self) -> ConfigResult<Option<Duration>> {
        match self.pending_fill_timeout_secs {
            None => Ok(None),
            Some(secs @ 1..=MAX_PENDING_FILL_TIMEOUT_SECS) => Ok(Some(Duration::from_secs(secs))),
            Some(secs) => Err(ConfigError::InvalidValue {
                field: "cache.filecache.pending_fill_timeout_secs",
                value: secs.to_string(),
                reason: format!("expected 1 to {MAX_PENDING_FILL_TIMEOUT_SECS} seconds"),
            }),
        }
    }

    /// The configured wait for a reopen without fanotify events, or the default.
    pub fn reopen_timeout(&self) -> ConfigResult<Duration> {
        match self.reopen_timeout_secs {
            None => Ok(Duration::from_secs(DEFAULT_REOPEN_TIMEOUT_SECS)),
            Some(secs @ 1..=MAX_REOPEN_TIMEOUT_SECS) => Ok(Duration::from_secs(secs)),
            Some(secs) => Err(ConfigError::InvalidValue {
                field: "cache.filecache.reopen_timeout_secs",
                value: secs.to_string(),
                reason: format!("expected 1 to {MAX_REOPEN_TIMEOUT_SECS} seconds"),
            }),
        }
    }
}

/// Stat `work_dir`, creating it if it does not exist yet, and check it is really a directory.
///
/// `field` names the configuration field for the error message, since both the file cache and
/// the fanotify cache have a `work_dir` and a failure has to say which one.
fn ensure_work_dir<'a>(work_dir: &'a str, field: &'static str) -> ConfigResult<&'a str> {
    let md = fs::metadata(work_dir)
        .or_else(|_| {
            fs::create_dir_all(work_dir)?;
            fs::metadata(work_dir)
        })
        .map_err(|e| ConfigError::io(Path::new(work_dir), e))?;

    if md.is_dir() {
        Ok(work_dir)
    } else {
        Err(ConfigError::InvalidValue {
            field,
            value: work_dir.to_string(),
            reason: "not a directory".to_string(),
        })
    }
}

/// Configuration information for fanotify pre-content hooks.
///
/// The fanotify cache backend replaces the deprecated fscache backend (Linux ≥ 6.14).
/// Blob files are placed in `work_dir`; the daemon mounts the EROFS filesystem at
/// `mountpoint` and serves on-demand reads via `FAN_PRE_ACCESS` events.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FanotifyConfig {
    /// Working directory containing bootstrap + sparse blob files.
    #[serde(default = "default_work_dir")]
    pub work_dir: String,
    /// Mountpoint for the EROFS filesystem.
    #[serde(default)]
    pub mountpoint: String,
    /// Mount with the EROFS `inode_share,domain_id=<this>` options (Linux 7.0+), sharing page
    /// cache with other mounts of the domain whose files carry equal fingerprint xattrs. Every
    /// image in a domain must be trusted: a forged fingerprint aliases another image's pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_inode_share_domain: Option<String>,
}

impl FanotifyConfig {
    /// Get the working directory.
    pub fn get_work_dir(&self) -> ConfigResult<&str> {
        ensure_work_dir(&self.work_dir, "cache.fanotify.work_dir")
    }
}

/// Configuration information for RAFS filesystem.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RafsConfigV2 {
    /// Filesystem metadata cache mode.
    #[serde(default = "default_rafs_mode")]
    pub mode: String,
    /// Amplified user IO request batch size to read data from remote storage backend / local cache.
    #[serde(rename = "batch_size", default = "default_user_io_batch_size")]
    pub user_io_batch_size: usize,
    /// Whether to validate data digest.
    #[serde(default)]
    pub validate: bool,
    /// Enable support of extended attributes.
    #[serde(default)]
    pub enable_xattr: bool,
    /// Record file operation metrics for each file.
    ///
    /// Better to keep it off in production environment due to possible resource consumption.
    #[serde(default)]
    pub iostats_files: bool,
    /// Record filesystem access pattern.
    #[serde(default)]
    pub access_pattern: bool,
    /// Record file name if file access trace log.
    #[serde(default)]
    pub latest_read_files: bool,
    /// Filesystem prefetching configuration.
    #[serde(default)]
    pub prefetch: PrefetchConfigV2,
}

impl RafsConfigV2 {
    /// Validate RAFS filesystem configuration information.
    pub fn validate(&self) -> bool {
        if self.mode != "direct" && self.mode != "cached" {
            return false;
        }
        if self.user_io_batch_size > 0x10000000 {
            return false;
        }
        if self.prefetch.enable {
            if self.prefetch.batch_size > 0x10000000 {
                return false;
            }
            if self.prefetch.threads_count == 0 || self.prefetch.threads_count > 1024 {
                return false;
            }
        }

        true
    }
}

/// Configuration information for blob data prefetching.
#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct PrefetchConfigV2 {
    /// Whether to enable blob data prefetching.
    pub enable: bool,
    /// Number of data prefetching working threads.
    #[serde(rename = "threads", default = "default_prefetch_threads_count")]
    pub threads_count: usize,
    /// The amplify batch size to prefetch data from backend.
    #[serde(default = "default_prefetch_batch_size")]
    pub batch_size: usize,
    /// Network bandwidth rate limit in unit of Bytes and Zero means no limit.
    #[serde(default)]
    pub bandwidth_limit: u32,
    /// Prefetch all data from backend.
    #[serde(default)]
    pub prefetch_all: bool,
    /// Enable streaming blob prefetch for Dragonfly proxy.
    ///
    /// When enabled, sends rangeless GET to make the proxy cache entire blobs
    /// instead of the normal per-chunk fs prefetch. Only effective when `enable`
    /// is also true and a Dragonfly proxy is configured. Reuses `threads_count`
    /// and `bandwidth_limit` for concurrency and bandwidth control; retries are
    /// fixed at 10 attempts per blob.
    #[serde(default)]
    pub stream_prefetch: bool,
}

/// Configuration information for network proxy.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProxyConfig {
    /// Access remote storage backend via proxy, e.g. Dragonfly dfdaemon server URL.
    #[serde(default)]
    pub url: String,
    /// Proxy health checking endpoint.
    #[serde(default)]
    pub ping_url: String,
    /// Fallback to remote storage backend if proxy ping failed.
    #[serde(default = "default_true")]
    pub fallback: bool,
    /// Interval for proxy health checking, in seconds.
    #[serde(default = "default_check_interval")]
    pub check_interval: u64,
    /// Replace URL to http to request source registry with proxy, and allow fallback to https if the proxy is unhealthy.
    #[serde(default)]
    pub use_http: bool,
    /// Elapsed time to pause proxy health check when the request is inactive, in seconds.
    #[serde(default = "default_check_pause_elapsed")]
    pub check_pause_elapsed: u64,
    /// Dragonfly scheduler endpoint URL for SDK-based proxy.
    #[serde(default)]
    pub dragonfly_scheduler_endpoint: String,
    /// Timeout of one Dragonfly SDK request, in seconds. Raise it when the proxy may queue
    /// requests, for example behind a rate limit to the source.
    #[serde(default = "default_dragonfly_sdk_timeout")]
    pub dragonfly_sdk_timeout: u64,
    /// Fetch registry bearer tokens through the proxy too. For a plain forward proxy on a
    /// network where the token server is reachable only through it. Off by default: a
    /// Dragonfly proxy serves blobs, not auth, so tokens go direct. `use_http` rewrites the
    /// token URL as well then.
    #[serde(default)]
    pub auth_via_proxy: bool,
}

fn default_dragonfly_sdk_timeout() -> u64 {
    5
}

impl ProxyConfig {
    /// Timeout of one Dragonfly SDK request. Zero would fail every request at once, so it
    /// means the default.
    pub fn dragonfly_sdk_timeout(&self) -> std::time::Duration {
        let secs = match self.dragonfly_sdk_timeout {
            0 => default_dragonfly_sdk_timeout(),
            secs => secs,
        };
        std::time::Duration::from_secs(secs)
    }
}

// Manual: a proxy URL may carry `user:password@`, and the backend configs that embed this one
// are printed with `{:?}`.
impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("url", &redact_url(&self.url))
            .field("ping_url", &redact_url(&self.ping_url))
            .field("fallback", &self.fallback)
            .field("check_interval", &self.check_interval)
            .field("use_http", &self.use_http)
            .field("check_pause_elapsed", &self.check_pause_elapsed)
            .field(
                "dragonfly_scheduler_endpoint",
                &redact_url(&self.dragonfly_scheduler_endpoint),
            )
            .field("dragonfly_sdk_timeout", &self.dragonfly_sdk_timeout)
            .field("auth_via_proxy", &self.auth_via_proxy)
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            ping_url: String::new(),
            fallback: true,
            check_interval: 5,
            use_http: false,
            check_pause_elapsed: 300,
            dragonfly_scheduler_endpoint: String::new(),
            dragonfly_sdk_timeout: default_dragonfly_sdk_timeout(),
            auth_via_proxy: false,
        }
    }
}

/// Configuration information for a cached blob`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlobCacheEntryConfigV2 {
    /// Configuration file format version number, must be 2.
    pub version: u32,
    /// Identifier for the instance.
    #[serde(default)]
    pub id: String,
    /// Configuration information for storage backend.
    #[serde(default)]
    pub backend: BackendConfigV2,
    /// Configuration for external storage backends, order insensitivity.
    #[serde(default)]
    pub external_backends: Vec<ExternalBackendConfig>,
    /// Configuration information for local cache system.
    #[serde(default)]
    pub cache: CacheConfigV2,
    /// Optional file path for metadata blob.
    #[serde(default)]
    pub metadata_path: Option<String>,
    /// How read-only metadata files are loaded into memory.
    #[serde(default, skip_serializing_if = "MetadataSource::is_default")]
    pub metadata_source: MetadataSource,
}

impl BlobCacheEntryConfigV2 {
    /// Read configuration information from a file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> ConfigResult<Self> {
        let content = read_config_file(path.as_ref())?;
        Self::from_str(&content)
    }

    /// Validate the configuration object.
    pub fn validate(&self) -> bool {
        if self.version != 2 {
            return false;
        }
        let config: ConfigV2 = self.into();
        config.validate()
    }

    /// Clone the object with all secrets removed.
    pub fn clone_without_secrets(&self) -> Self {
        let mut config: ConfigV2 = self.into();
        config = config.clone_without_secrets();

        BlobCacheEntryConfigV2 {
            version: self.version,
            id: self.id.clone(),
            backend: config.backend.unwrap_or_default(),
            external_backends: config.external_backends,
            cache: config.cache.unwrap_or_default(),
            metadata_path: self.metadata_path.clone(),
            metadata_source: self.metadata_source,
        }
    }
}

impl FromStr for BlobCacheEntryConfigV2 {
    type Err = ConfigError;

    fn from_str(s: &str) -> ConfigResult<BlobCacheEntryConfigV2> {
        if let Ok(v) = serde_json::from_str::<BlobCacheEntryConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntryConfigV2"))
            };
        }
        if let Ok(v) = serde_yaml::from_str::<BlobCacheEntryConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntryConfigV2"))
            };
        }
        if let Ok(v) = toml::from_str::<BlobCacheEntryConfigV2>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntryConfigV2"))
            };
        }
        Err(ConfigError::Unparsable("BlobCacheEntryConfigV2"))
    }
}

impl From<&BlobCacheEntryConfigV2> for ConfigV2 {
    fn from(c: &BlobCacheEntryConfigV2) -> Self {
        ConfigV2 {
            version: c.version,
            id: c.id.clone(),
            backend: Some(c.backend.clone()),
            external_backends: c.external_backends.clone(),
            cache: Some(c.cache.clone()),
            rafs: None,
            overlay: None,
            metadata_source: c.metadata_source,
            internal: ConfigV2Internal::default(),
        }
    }
}

/// How read-only metadata files (RAFS bootstraps, blob compression contexts and chunk digest
/// files) are brought into memory. Readers see the same bytes either way. Configured as
/// `metadata_source = "mmap" | "read"`; any other value is rejected.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MetadataSource {
    /// Map the file: pages are loaded on first access and shared with the page cache. The file
    /// must not change while mapped.
    #[default]
    Mmap,
    /// Copy the file into memory when it is loaded. Costs its size in memory up front, and later
    /// writes to the file are not seen. Miri can check only this form.
    Read,
}

impl MetadataSource {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Internal runtime configuration.
#[derive(Clone, Debug)]
pub struct ConfigV2Internal {
    /// It's possible to access the raw or more blob objects.
    pub blob_accessible: Arc<AtomicBool>,
}

impl Default for ConfigV2Internal {
    fn default() -> Self {
        ConfigV2Internal {
            blob_accessible: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl PartialEq for ConfigV2Internal {
    fn eq(&self, other: &Self) -> bool {
        self.blob_accessible() == other.blob_accessible()
    }
}

impl Eq for ConfigV2Internal {}

impl ConfigV2Internal {
    /// Get the auto-probe flag.
    pub fn blob_accessible(&self) -> bool {
        self.blob_accessible.load(Ordering::Relaxed)
    }

    /// Set the auto-probe flag.
    pub fn set_blob_accessible(&self, accessible: bool) {
        self.blob_accessible.store(accessible, Ordering::Relaxed);
    }
}

/// Blob cache object type for nydus/rafs bootstrap blob.
pub const BLOB_CACHE_TYPE_META_BLOB: &str = "bootstrap";
/// Blob cache object type for nydus/rafs data blob.
pub const BLOB_CACHE_TYPE_DATA_BLOB: &str = "datablob";

/// Configuration information for a cached blob.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct BlobCacheEntry {
    /// Type of blob object, bootstrap or data blob.
    #[serde(rename = "type")]
    pub blob_type: String,
    /// Blob id.
    #[serde(rename = "id")]
    pub blob_id: String,
    /// Configuration information to generate blob cache object.
    #[serde(default, rename = "config")]
    pub(crate) blob_config_legacy: Option<BlobCacheEntryConfig>,
    /// Configuration information to generate blob cache object.
    #[serde(default, rename = "config_v2")]
    pub blob_config: Option<BlobCacheEntryConfigV2>,
    /// Domain id for the blob, which is used to group cached blobs into management domains.
    #[serde(default)]
    pub domain_id: String,
}

impl BlobCacheEntry {
    pub fn prepare_configuration_info(&mut self) -> bool {
        if self.blob_config.is_none()
            && let Some(legacy) = self.blob_config_legacy.as_ref()
        {
            match legacy.try_into() {
                Err(_) => return false,
                Ok(v) => self.blob_config = Some(v),
            }
        }

        match self.blob_config.as_ref() {
            None => false,
            Some(cfg) => cfg.cache.validate() && cfg.backend.validate(),
        }
    }

    /// Clone the object with all secrets removed from embedded configuration.
    pub fn clone_without_secrets(&self) -> Self {
        let mut entry = self.clone();

        if entry.blob_config.is_none()
            && let Some(legacy) = self.blob_config_legacy.as_ref()
            && let Ok(config) = legacy.try_into()
        {
            entry.blob_config = Some(config);
        }
        entry.blob_config_legacy = None;
        if let Some(config) = entry.blob_config.as_mut() {
            *config = config.clone_without_secrets();
        }

        entry
    }
}

impl BlobCacheEntry {
    /// Read configuration information from a file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> ConfigResult<Self> {
        let content = read_config_file(path.as_ref())?;
        Self::from_str(&content)
    }

    /// Validate the configuration object.
    pub fn validate(&self) -> bool {
        if self.blob_type != BLOB_CACHE_TYPE_META_BLOB
            && self.blob_type != BLOB_CACHE_TYPE_DATA_BLOB
        {
            log::warn!("invalid blob type {} for blob cache entry", self.blob_type);
            return false;
        }
        if let Some(config) = self.blob_config.as_ref()
            && !config.validate()
        {
            return false;
        }
        true
    }
}

impl FromStr for BlobCacheEntry {
    type Err = ConfigError;

    fn from_str(s: &str) -> ConfigResult<BlobCacheEntry> {
        if let Ok(v) = serde_json::from_str::<BlobCacheEntry>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntry"))
            };
        }
        if let Ok(v) = serde_yaml::from_str::<BlobCacheEntry>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntry"))
            };
        }
        if let Ok(v) = toml::from_str::<BlobCacheEntry>(s) {
            return if v.validate() {
                Ok(v)
            } else {
                Err(ConfigError::Invalid("BlobCacheEntry"))
            };
        }
        Err(ConfigError::Unparsable("BlobCacheEntry"))
    }
}

/// Configuration information for a list of cached blob objects.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct BlobCacheList {
    /// List of blob configuration information.
    pub blobs: Vec<BlobCacheEntry>,
}

impl BlobCacheList {
    /// Read blob cache list configuration from a file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> ConfigResult<Self> {
        let content = read_config_file(path.as_ref())?;
        Self::from_str(&content)
    }

    fn prepare_and_validate(mut self) -> ConfigResult<Self> {
        for blob in self.blobs.iter_mut() {
            if !blob.prepare_configuration_info() || !blob.validate() {
                return Err(ConfigError::Invalid("BlobCacheEntry"));
            }
        }
        Ok(self)
    }
}

impl FromStr for BlobCacheList {
    type Err = ConfigError;

    fn from_str(s: &str) -> ConfigResult<BlobCacheList> {
        if let Ok(v) = serde_json::from_str::<BlobCacheList>(s) {
            return v.prepare_and_validate();
        }
        if let Ok(v) = serde_yaml::from_str::<BlobCacheList>(s) {
            return v.prepare_and_validate();
        }
        if let Ok(v) = toml::from_str::<BlobCacheList>(s) {
            return v.prepare_and_validate();
        }
        Err(ConfigError::Unparsable("BlobCacheList"))
    }
}

fn redact_sensitive_map(map: &mut HashMap<String, String>) {
    for (key, value) in map.iter_mut() {
        let key = key.to_ascii_lowercase();
        if key.contains("auth")
            || key.contains("password")
            || key.contains("secret")
            || key.contains("token")
            || key.contains("access_key")
            || key.contains("encryption_key")
        {
            value.clear();
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_http_scheme() -> String {
    "https".to_string()
}

fn default_http_timeout() -> u32 {
    5
}

fn default_check_interval() -> u64 {
    5
}

fn default_check_pause_elapsed() -> u64 {
    300
}

fn default_work_dir() -> String {
    ".".to_string()
}

pub fn default_user_io_batch_size() -> usize {
    1024 * 1024
}

pub fn default_prefetch_batch_size() -> usize {
    1024 * 1024
}

pub fn default_prefetch_threads_count() -> usize {
    8
}

fn default_prefetch_all() -> bool {
    true
}

fn default_rafs_mode() -> String {
    "direct".to_string()
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// For backward compatibility
////////////////////////////////////////////////////////////////////////////////////////////////////

/// Configuration information for storage backend.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct BackendConfig {
    /// Type of storage backend.
    #[serde(rename = "type")]
    pub backend_type: String,
    /// Configuration for storage backend.
    /// Possible value: `LocalFsConfig`, `RegistryConfig`, `OssConfig`, `LocalDiskConfig`.
    #[serde(rename = "config")]
    pub backend_config: Value,
}

impl TryFrom<&BackendConfig> for BackendConfigV2 {
    type Error = ConfigError;

    fn try_from(value: &BackendConfig) -> ConfigResult<Self> {
        let mut config = BackendConfigV2 {
            backend_type: value.backend_type.clone(),
            localdisk: None,
            localfs: None,
            oss: None,
            s3: None,
            registry: None,
            http_proxy: None,
        };

        match value.backend_type.as_str() {
            "localdisk" => {
                config.localdisk = Some(serde_json::from_value(value.backend_config.clone())?);
            }
            "localfs" => {
                config.localfs = Some(serde_json::from_value(value.backend_config.clone())?);
            }
            "oss" => {
                config.oss = Some(serde_json::from_value(value.backend_config.clone())?);
            }
            "s3" => {
                config.s3 = Some(serde_json::from_value(value.backend_config.clone())?);
            }
            "registry" => {
                config.registry = Some(serde_json::from_value(value.backend_config.clone())?);
            }
            v => {
                return Err(ConfigError::Unsupported {
                    kind: "backend",
                    name: v.to_string(),
                });
            }
        }

        Ok(config)
    }
}

/// Configuration information for blob cache manager.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct CacheConfig {
    /// Type of blob cache: "blobcache", "filecache" or ""
    #[serde(default, rename = "type")]
    pub cache_type: String,
    /// Whether the data from the cache is compressed, not used anymore.
    #[serde(default, rename = "compressed")]
    pub cache_compressed: bool,
    /// Blob cache manager specific configuration: FileCacheConfig, FanotifyConfig.
    #[serde(default, rename = "config")]
    pub cache_config: Value,
    /// Whether to validate data read from the cache.
    #[serde(default, rename = "validate")]
    pub cache_validate: bool,
    /// Configuration for blob data prefetching.
    #[serde(skip_serializing, skip_deserializing)]
    pub prefetch_config: BlobPrefetchConfig,
}

/// Additional configuration information for external backend, its items
/// will be merged to the configuration from image.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExternalBackendConfig {
    /// External backend identifier to merge.
    pub patch: HashMap<String, String>,
    /// External backend type.
    #[serde(rename = "type")]
    pub kind: String,
    /// External backend config items to merge.
    pub config: HashMap<String, String>,
}

// Manual: `patch` and `config` are free-form and may hold credentials.
impl std::fmt::Debug for ExternalBackendConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (mut patch, mut config) = (self.patch.clone(), self.config.clone());
        redact_sensitive_map(&mut patch);
        redact_sensitive_map(&mut config);
        f.debug_struct("ExternalBackendConfig")
            .field("patch", &patch)
            .field("kind", &self.kind)
            .field("config", &config)
            .finish()
    }
}

impl TryFrom<&CacheConfig> for CacheConfigV2 {
    type Error = ConfigError;

    fn try_from(v: &CacheConfig) -> ConfigResult<Self> {
        let mut config = CacheConfigV2 {
            cache_type: v.cache_type.clone(),
            cache_compressed: v.cache_compressed,
            cache_validate: v.cache_validate,
            prefetch: (&v.prefetch_config).into(),
            file_cache: None,
            fanotify: None,
        };

        match v.cache_type.as_str() {
            "blobcache" | "filecache" => {
                config.file_cache = Some(serde_json::from_value(v.cache_config.clone())?);
            }
            "fanotify" => {
                // The fanotify pre-content path reuses the file-cache machinery for its on-disk
                // blob cache (each blob's `.blob.data` file *is* the EROFS device). Populate
                // `file_cache` as well — it's structurally compatible (both carry `work_dir`) — so
                // `FileCacheMgr`/`get_filecache_config()` work. `fanotify` keeps the EROFS mountpoint.
                config.fanotify = Some(serde_json::from_value(v.cache_config.clone())?);
                config.file_cache = Some(serde_json::from_value(v.cache_config.clone())?);
            }
            "" | "dummycache" => {}
            t => {
                return Err(ConfigError::Unsupported {
                    kind: "cache",
                    name: t.to_string(),
                });
            }
        }

        Ok(config)
    }
}

/// Configuration information to create blob cache manager.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct FactoryConfig {
    /// Id of the factory.
    #[serde(default)]
    pub id: String,
    /// Configuration for storage backend.
    pub backend: BackendConfig,
    /// Configuration for external storage backends, order insensitivity.
    #[serde(default)]
    pub external_backends: Vec<ExternalBackendConfig>,
    /// Configuration for blob cache manager.
    #[serde(default)]
    pub cache: CacheConfig,
}

/// Rafs storage backend configuration information.
#[derive(Clone, Default, Deserialize)]
struct RafsConfig {
    /// Configuration for storage subsystem.
    pub device: FactoryConfig,
    /// Filesystem working mode.
    pub mode: String,
    /// Whether to validate data digest before use.
    #[serde(default)]
    pub digest_validate: bool,
    /// Io statistics.
    #[serde(default)]
    pub iostats_files: bool,
    /// Filesystem prefetching configuration.
    #[serde(default)]
    pub fs_prefetch: FsPrefetchControl,
    /// Enable extended attributes.
    #[serde(default)]
    pub enable_xattr: bool,
    /// Record filesystem access pattern.
    #[serde(default)]
    pub access_pattern: bool,
    /// Record file name if file access trace log.
    #[serde(default)]
    pub latest_read_files: bool,
    // Amplified user IO request batch size to read data from remote storage backend / local cache.
    // ZERO value means, amplifying user io is not enabled.
    #[serde(rename = "amplify_io", default = "default_user_io_batch_size")]
    pub user_io_batch_size: usize,
}

impl TryFrom<RafsConfig> for ConfigV2 {
    type Error = ConfigError;

    fn try_from(v: RafsConfig) -> ConfigResult<Self> {
        let backend: BackendConfigV2 = (&v.device.backend).try_into()?;
        let mut cache: CacheConfigV2 = (&v.device.cache).try_into()?;
        let rafs = RafsConfigV2 {
            mode: v.mode,
            user_io_batch_size: v.user_io_batch_size,
            validate: v.digest_validate,
            enable_xattr: v.enable_xattr,
            iostats_files: v.iostats_files,
            access_pattern: v.access_pattern,
            latest_read_files: v.latest_read_files,
            prefetch: v.fs_prefetch.into(),
        };
        if !cache.prefetch.enable && rafs.prefetch.enable {
            cache.prefetch = rafs.prefetch.clone();
        }

        Ok(ConfigV2 {
            version: 2,
            id: v.device.id,
            backend: Some(backend),
            external_backends: v.device.external_backends,
            cache: Some(cache),
            rafs: Some(rafs),
            overlay: None,
            metadata_source: MetadataSource::default(),
            internal: ConfigV2Internal::default(),
        })
    }
}

/// Configuration information for filesystem data prefetch.
#[derive(Clone, Default, Deserialize)]
struct FsPrefetchControl {
    /// Whether the filesystem layer data prefetch is enabled or not.
    #[serde(default)]
    pub enable: bool,

    /// How many working threads to prefetch data.
    #[serde(default = "default_prefetch_threads_count")]
    pub threads_count: usize,

    /// The amplify batch size to prefetch data from backend.
    #[serde(rename = "merging_size", default = "default_prefetch_batch_size")]
    pub batch_size: usize,

    /// Network bandwidth limitation for prefetching.
    ///
    /// In unit of Bytes. It sets a limit to prefetch bandwidth usage in order to
    /// reduce congestion with normal user IO.
    /// bandwidth_limit == 0 -- prefetch bandwidth ratelimit disabled
    /// bandwidth_limit > 0  -- prefetch bandwidth ratelimit enabled.
    ///                        Please note that if the value is less than Rafs chunk size,
    ///                        it will be raised to the chunk size.
    #[serde(default, rename = "bandwidth_rate")]
    pub bandwidth_limit: u32,

    /// Whether to prefetch all filesystem data.
    #[serde(default = "default_prefetch_all")]
    pub prefetch_all: bool,

    /// Enable streaming blob prefetch for Dragonfly proxy.
    ///
    /// Reuses `threads_count` and `bandwidth_limit` for concurrency and bandwidth
    /// control. Only effective when `enable` is true.
    #[serde(default)]
    pub stream_prefetch: bool,
}

impl From<FsPrefetchControl> for PrefetchConfigV2 {
    fn from(v: FsPrefetchControl) -> Self {
        PrefetchConfigV2 {
            enable: v.enable,
            threads_count: v.threads_count,
            batch_size: v.batch_size,
            bandwidth_limit: v.bandwidth_limit,
            prefetch_all: v.prefetch_all,
            stream_prefetch: v.stream_prefetch,
        }
    }
}

/// Configuration information for blob data prefetching.
#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
struct BlobPrefetchConfig {
    /// Whether to enable blob data prefetching.
    pub enable: bool,
    /// Number of data prefetching working threads.
    pub threads_count: usize,
    /// The amplify batch size to prefetch data from backend.
    #[serde(rename = "merging_size")]
    pub batch_size: usize,
    /// Network bandwidth rate limit in unit of Bytes and Zero means no limit.
    #[serde(rename = "bandwidth_rate")]
    pub bandwidth_limit: u32,
}

impl From<&BlobPrefetchConfig> for PrefetchConfigV2 {
    fn from(v: &BlobPrefetchConfig) -> Self {
        PrefetchConfigV2 {
            enable: v.enable,
            threads_count: v.threads_count,
            batch_size: v.batch_size,
            bandwidth_limit: v.bandwidth_limit,
            prefetch_all: true,
            ..Default::default()
        }
    }
}

/// Configuration information for a cached blob, corresponding to `FactoryConfig`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct BlobCacheEntryConfig {
    /// Identifier for the blob cache configuration: corresponding to `FactoryConfig::id`.
    #[serde(default)]
    id: String,
    /// Type of storage backend, corresponding to `FactoryConfig::BackendConfig::backend_type`.
    backend_type: String,
    /// Configuration for storage backend, corresponding to `FactoryConfig::BackendConfig::backend_config`.
    ///
    /// Possible value: `LocalFsConfig`, `RegistryConfig`, `OssConfig`, `LocalDiskConfig`.
    backend_config: Value,
    /// Configuration for external storage backends, order insensitivity.
    #[serde(default)]
    external_backends: Vec<ExternalBackendConfig>,
    /// Type of blob cache, corresponding to `FactoryConfig::CacheConfig::cache_type`.
    ///
    /// Possible value: "filecache", "filecache".
    cache_type: String,
    /// Configuration for blob cache, corresponding to `FactoryConfig::CacheConfig::cache_config`.
    ///
    /// Possible value: `FileCacheConfig`, `FanotifyConfig`.
    cache_config: Value,
    /// Configuration for data prefetch.
    #[serde(default)]
    prefetch_config: BlobPrefetchConfig,
    /// Optional file path for metadata blobs.
    #[serde(default)]
    metadata_path: Option<String>,
}

impl TryFrom<&BlobCacheEntryConfig> for BlobCacheEntryConfigV2 {
    type Error = ConfigError;

    fn try_from(v: &BlobCacheEntryConfig) -> ConfigResult<Self> {
        let backend_config = BackendConfig {
            backend_type: v.backend_type.clone(),
            backend_config: v.backend_config.clone(),
        };
        let cache_config = CacheConfig {
            cache_type: v.cache_type.clone(),
            cache_compressed: false,
            cache_config: v.cache_config.clone(),
            cache_validate: false,
            prefetch_config: v.prefetch_config.clone(),
        };

        Ok(BlobCacheEntryConfigV2 {
            version: 2,
            id: v.id.clone(),
            backend: (&backend_config).try_into()?,
            external_backends: v.external_backends.clone(),
            cache: (&cache_config).try_into()?,
            metadata_path: v.metadata_path.clone(),
            metadata_source: MetadataSource::default(),
        })
    }
}

/// Configuration information for Overlay filesystem.
/// OverlayConfig is used to configure the writable layer(upper layer),
/// The filesystem will be writable when OverlayConfig is set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OverlayConfig {
    pub upper_dir: String,
    pub work_dir: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BLOB_CACHE_TYPE_META_BLOB, BlobCacheEntry};
    use vmm_sys_util::tempfile::TempFile;

    #[test]
    fn test_redacted_string_keeps_secrets_out_of_debug_output() {
        let json = r#"{"host":"registry.example.com","repo":"library/x",
            "auth":"not-a-real-auth","registry_token":"not-a-real-token"}"#;
        let registry: RegistryConfig = serde_json::from_str(json).unwrap();
        let printed = format!("{registry:?} {}", registry.auth.as_ref().unwrap());
        assert!(!printed.contains("not-a-real"), "{printed}");
        assert!(printed.contains("[REDACTED]"), "{printed}");
        assert_eq!(registry.auth.as_ref().unwrap().expose(), "not-a-real-auth");

        // The serialized form is the plain string, as before.
        let value = serde_json::to_value(&registry).unwrap();
        assert_eq!(value["auth"], "not-a-real-auth");
        assert_eq!(value["registry_token"], "not-a-real-token");

        let oss: OssConfig = serde_json::from_str(
            r#"{"endpoint":"e","bucket_name":"b","access_key_secret":"not-a-real-secret"}"#,
        )
        .unwrap();
        assert!(!format!("{oss:?}").contains("not-a-real"));

        // A proxy URL's userinfo, and credential-like keys of an external backend.
        let mut with_proxy = registry.clone();
        with_proxy.proxy.url = "http://user:not-a-real-pass@proxy.example.com:65001".to_string();
        let printed = format!("{with_proxy:?}");
        assert!(!printed.contains("not-a-real"), "{printed}");
        assert!(printed.contains("proxy.example.com:65001"), "{printed}");
        let external = ExternalBackendConfig {
            patch: HashMap::from([("auth".to_string(), "not-a-real-auth".to_string())]),
            kind: "x".to_string(),
            config: HashMap::from([
                (
                    "access_key_secret".to_string(),
                    "not-a-real-secret".to_string(),
                ),
                ("bucket".to_string(), "kept".to_string()),
            ]),
        };
        let printed = format!("{external:?}");
        assert!(!printed.contains("not-a-real"), "{printed}");
        assert!(printed.contains("kept"), "{printed}");
        assert_eq!(
            serde_json::to_value(&oss).unwrap()["access_key_secret"],
            "not-a-real-secret"
        );
    }

    #[test]
    fn test_metadata_source_config() {
        let config: ConfigV2 = toml::from_str("version = 2").unwrap();
        assert_eq!(config.metadata_source, MetadataSource::Mmap);
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("metadata_source")
        );

        let config: ConfigV2 =
            serde_json::from_str(r#"{"version": 2, "metadata_source": "read"}"#).unwrap();
        assert_eq!(config.metadata_source, MetadataSource::Read);
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains(r#""metadata_source":"read""#));
        assert_eq!(serde_json::from_str::<ConfigV2>(&json).unwrap(), config);
        assert!(ConfigV2::from_str(r#"{"version": 2, "metadata_source": "Read"}"#).is_err());
        assert!(ConfigV2::from_str(r#"{"version": 2, "metadata_source": "file"}"#).is_err());

        let entry: BlobCacheEntryConfigV2 =
            serde_json::from_str(r#"{"version": 2, "metadata_source": "read"}"#).unwrap();
        assert_eq!(entry.metadata_source, MetadataSource::Read);
        assert_eq!(ConfigV2::from(&entry).metadata_source, MetadataSource::Read);
        assert_eq!(
            entry.clone_without_secrets().metadata_source,
            MetadataSource::Read
        );
        assert!(
            serde_json::from_str::<BlobCacheEntryConfigV2>(
                r#"{"version": 2, "metadata_source": "mapped"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn test_blob_prefetch_config() {
        let config = BlobPrefetchConfig::default();
        assert!(!config.enable);
        assert_eq!(config.threads_count, 0);
        assert_eq!(config.batch_size, 0);
        assert_eq!(config.bandwidth_limit, 0);

        let content = r#"{
            "enable": true,
            "threads_count": 2,
            "merging_size": 4,
            "bandwidth_rate": 5
        }"#;
        let config: BlobPrefetchConfig = serde_json::from_str(content).unwrap();
        assert!(config.enable);
        assert_eq!(config.threads_count, 2);
        assert_eq!(config.batch_size, 4);
        assert_eq!(config.bandwidth_limit, 5);

        let config: PrefetchConfigV2 = (&config).into();
        assert!(config.enable);
        assert_eq!(config.threads_count, 2);
        assert_eq!(config.batch_size, 4);
        assert_eq!(config.bandwidth_limit, 5);
        assert!(config.prefetch_all);
    }

    #[test]
    fn test_file_cache_config() {
        let config: FileCacheConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(&config.work_dir, ".");
        assert!(!config.disable_indexed_map);

        let config: FileCacheConfig =
            serde_json::from_str("{\"work_dir\":\"/tmp\",\"disable_indexed_map\":true}").unwrap();
        assert_eq!(&config.work_dir, "/tmp");
        assert!(config.get_work_dir().is_ok());
        assert!(config.disable_indexed_map);

        let config: FileCacheConfig =
            serde_json::from_str("{\"work_dir\":\"/proc/mounts\",\"disable_indexed_map\":true}")
                .unwrap();
        assert!(config.get_work_dir().is_err());
    }

    #[test]
    fn test_pending_fill_timeout() {
        let config: FileCacheConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config.pending_fill_timeout().unwrap(), None);
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("pending_fill")
        );

        let config: FileCacheConfig =
            serde_json::from_str("{\"pending_fill_timeout_secs\":600}").unwrap();
        assert_eq!(
            config.pending_fill_timeout().unwrap(),
            Some(Duration::from_secs(600))
        );

        let cache = |secs: u64| CacheConfigV2 {
            cache_type: "filecache".to_string(),
            file_cache: Some(FileCacheConfig {
                work_dir: "/tmp".to_string(),
                pending_fill_timeout_secs: Some(secs),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cache(1).validate());
        assert!(cache(MAX_PENDING_FILL_TIMEOUT_SECS).validate());
        assert!(!cache(0).validate());
        assert!(!cache(MAX_PENDING_FILL_TIMEOUT_SECS + 1).validate());
    }

    #[test]
    fn test_reopen_timeout() {
        let config: FileCacheConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config.reopen_timeout().unwrap(), Duration::from_secs(10));
        assert!(!serde_json::to_string(&config).unwrap().contains("reopen"));

        let config: FileCacheConfig = serde_json::from_str("{\"reopen_timeout_secs\":60}").unwrap();
        assert_eq!(config.reopen_timeout().unwrap(), Duration::from_secs(60));

        let cache = |secs: u64| CacheConfigV2 {
            cache_type: "filecache".to_string(),
            file_cache: Some(FileCacheConfig {
                work_dir: "/tmp".to_string(),
                reopen_timeout_secs: Some(secs),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cache(1).validate());
        assert!(cache(MAX_REOPEN_TIMEOUT_SECS).validate());
        assert!(!cache(0).validate());
        assert!(!cache(MAX_REOPEN_TIMEOUT_SECS + 1).validate());
    }

    #[test]
    fn test_fs_cache_config() {
        let config: FanotifyConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(&config.work_dir, ".");

        let config: FileCacheConfig = serde_json::from_str("{\"work_dir\":\"/tmp\"}").unwrap();
        assert_eq!(&config.work_dir, "/tmp");
        assert!(config.get_work_dir().is_ok());

        let config: FileCacheConfig =
            serde_json::from_str("{\"work_dir\":\"/proc/mounts\"}").unwrap();
        assert!(config.get_work_dir().is_err());
    }

    #[test]
    fn test_blob_cache_entry() {
        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "localfs",
                "backend_config": {},
                "cache_type": "filecache",
                "cache_config": {},
                "prefetch_config": {
                    "enable": true,
                    "threads_count": 2,
                    "merging_size": 4,
                    "bandwidth_rate": 5
                },
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        let config: BlobCacheEntry = serde_json::from_str(content).unwrap();
        assert_eq!(&config.blob_type, BLOB_CACHE_TYPE_META_BLOB);
        assert_eq!(&config.blob_id, "blob1");
        assert_eq!(&config.domain_id, "domain1");

        let blob_config = config.blob_config_legacy.as_ref().unwrap();
        assert_eq!(blob_config.id, "cache1");
        assert_eq!(blob_config.backend_type, "localfs");
        assert_eq!(blob_config.cache_type, "filecache");
        assert!(blob_config.cache_config.is_object());
        assert!(blob_config.prefetch_config.enable);
        assert_eq!(blob_config.prefetch_config.threads_count, 2);
        assert_eq!(blob_config.prefetch_config.batch_size, 4);
        assert_eq!(
            blob_config.metadata_path.as_ref().unwrap().as_str(),
            "/tmp/metadata1"
        );

        let blob_config: BlobCacheEntryConfigV2 = blob_config.try_into().unwrap();
        assert_eq!(blob_config.id, "cache1");
        assert_eq!(blob_config.backend.backend_type, "localfs");
        assert_eq!(blob_config.cache.cache_type, "filecache");
        assert!(blob_config.cache.file_cache.is_some());
        assert!(blob_config.cache.prefetch.enable);
        assert_eq!(blob_config.cache.prefetch.threads_count, 2);
        assert_eq!(blob_config.cache.prefetch.batch_size, 4);
        assert_eq!(
            blob_config.metadata_path.as_ref().unwrap().as_str(),
            "/tmp/metadata1"
        );

        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "localfs",
                "backend_config": {},
                "cache_type": "filecache",
                "cache_config": {},
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        let config: BlobCacheEntry = serde_json::from_str(content).unwrap();
        let blob_config = config.blob_config_legacy.as_ref().unwrap();
        assert!(!blob_config.prefetch_config.enable);
        assert_eq!(blob_config.prefetch_config.threads_count, 0);
        assert_eq!(blob_config.prefetch_config.batch_size, 0);
    }

    #[test]
    fn test_proxy_config() {
        let content = r#"{
            "url": "foo.com",
            "ping_url": "ping.foo.com",
            "fallback": true
        }"#;
        let config: ProxyConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.url, "foo.com");
        assert_eq!(config.ping_url, "ping.foo.com");
        assert!(config.fallback);
        assert_eq!(config.check_interval, 5);
        assert_eq!(config.dragonfly_sdk_timeout, 5);
        assert_eq!(ProxyConfig::default().dragonfly_sdk_timeout, 5);

        let content = r#"{
            "url": "foo.com",
            "dragonfly_scheduler_endpoint": "http://127.0.0.1:8002",
            "dragonfly_sdk_timeout": 60
        }"#;
        let config: ProxyConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.dragonfly_sdk_timeout, 60);
        assert_eq!(
            config.dragonfly_sdk_timeout(),
            std::time::Duration::from_secs(60)
        );
        let zero = ProxyConfig {
            dragonfly_sdk_timeout: 0,
            ..Default::default()
        };
        assert_eq!(
            zero.dragonfly_sdk_timeout(),
            std::time::Duration::from_secs(5)
        );
    }

    #[test]
    fn test_oss_config() {
        let content = r#"{
            "endpoint": "test",
            "access_key_id": "test",
            "access_key_secret": "test",
            "bucket_name": "antsys-nydus",
            "object_prefix":"nydus_v2/"
        }"#;
        let config: OssConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.scheme, "https");
        assert!(!config.skip_verify);
        assert!(config.ca_cert_files.is_empty());
        assert_eq!(config.timeout, 5);
        assert_eq!(config.connect_timeout, 5);
    }

    #[test]
    fn test_s3_config() {
        let content = r#"{
            "endpoint": "test",
            "region": "us-east-1",
            "access_key_id": "test",
            "access_key_secret": "test",
            "bucket_name": "antsys-nydus",
            "object_prefix":"nydus_v2/"
        }"#;
        let config: OssConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.scheme, "https");
        assert!(!config.skip_verify);
        assert!(config.ca_cert_files.is_empty());
        assert_eq!(config.timeout, 5);
        assert_eq!(config.connect_timeout, 5);
    }

    #[test]
    fn test_registry_config() {
        let content = r#"{
	    "scheme": "http",
            "skip_verify": true,
	    "host": "my-registry:5000",
	    "repo": "test/repo",
	    "auth": "base64_encoded_auth",
	    "registry_token": "bearer_token",
	    "blob_redirected_host": "blob_redirected_host",
        "ca_cert_files": ["/etc/ssl/certs/my-ca.pem","/etc/ssl/certs/my-ca2.pem"]
        }"#;
        let config: RegistryConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.scheme, "http");
        assert!(config.skip_verify);
        assert_eq!(config.ca_cert_files.len(), 2);
        assert_eq!(config.ca_cert_files[0], "/etc/ssl/certs/my-ca.pem");
        assert_eq!(config.ca_cert_files[1], "/etc/ssl/certs/my-ca2.pem");
    }

    #[test]
    fn test_localfs_config() {
        let content = r#"{
            "blob_file": "blob_file",
            "dir": "blob_dir",
            "alt_dirs": ["dir1", "dir2"]
        }"#;
        let config: LocalFsConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.blob_file, "blob_file");
        assert_eq!(config.dir, "blob_dir");
        assert_eq!(config.alt_dirs, vec!["dir1", "dir2"]);
    }

    #[test]
    fn test_localdisk_config() {
        let content = r#"{
            "device_path": "device_path"
        }"#;
        let config: LocalDiskConfig = serde_json::from_str(content).unwrap();
        assert_eq!(config.device_path, "device_path");
    }

    #[test]
    fn test_backend_config() {
        let config = BackendConfig {
            backend_type: "localfs".to_string(),
            backend_config: Default::default(),
        };
        let str_val = serde_json::to_string(&config).unwrap();
        let config2 = serde_json::from_str(&str_val).unwrap();

        assert_eq!(config, config2);
    }

    #[test]
    fn test_v2_version() {
        let content = "version=2";
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_none());
    }

    #[test]
    fn test_v2_yaml_config() {
        let content = r#"version: 2
id: yaml-test
backend:
  type: registry
  registry:
    host: registry.example.com
    repo: library/test
    auth: dXNlcjpwYXNz
    registry_token: bearer-token
cache:
  type: filecache
  filecache:
    work_dir: /tmp
    encryption_key: secret-key
rafs:
  mode: direct
external_backends:
  - type: registry
    patch:
      auth: should-clear
    config:
      access_key_secret: should-clear
      regular_key: keep
"#;
        let config = ConfigV2::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert_eq!(config.id, "yaml-test");
        assert_eq!(
            config
                .backend
                .as_ref()
                .unwrap()
                .registry
                .as_ref()
                .unwrap()
                .auth
                .as_ref()
                .map(RedactedString::expose),
            Some("dXNlcjpwYXNz")
        );

        let redacted = config.clone_without_secrets();
        let registry = redacted
            .backend
            .as_ref()
            .unwrap()
            .registry
            .as_ref()
            .unwrap();
        assert!(registry.auth.is_none());
        assert!(registry.registry_token.is_none());
        assert!(
            redacted
                .cache
                .as_ref()
                .unwrap()
                .file_cache
                .as_ref()
                .unwrap()
                .encryption_key
                .is_empty()
        );
        assert_eq!(redacted.external_backends[0].patch["auth"], "");
        assert_eq!(
            redacted.external_backends[0].config["access_key_secret"],
            ""
        );
        assert_eq!(redacted.external_backends[0].config["regular_key"], "keep");
    }

    #[test]
    fn test_blob_cache_list_yaml_config() {
        let content = r#"blobs:
  - type: bootstrap
    id: blob1
    domain_id: domain1
    config_v2:
      version: 2
      id: cache1
      backend:
        type: localfs
        localfs:
          dir: /tmp
      cache:
        type: filecache
        filecache:
          work_dir: /tmp
      metadata_path: /tmp/bootstrap
"#;
        let list = BlobCacheList::from_str(content).unwrap();
        assert_eq!(list.blobs.len(), 1);
        assert!(list.blobs[0].blob_config.is_some());
    }

    #[test]
    fn test_v2_backend() {
        let content = r#"version=2
        [backend]
        type = "localfs"
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_some());
        assert!(config.cache.is_none());

        let backend = config.backend.as_ref().unwrap();
        assert_eq!(&backend.backend_type, "localfs");
        assert!(backend.localfs.is_none());
        assert!(backend.oss.is_none());
        assert!(backend.registry.is_none());
    }

    #[test]
    fn test_v2_backend_localfs() {
        let content = r#"version=2
        [backend]
        type = "localfs"
        [backend.localfs]
        blob_file = "/tmp/nydus.blob.data"
        dir = "/tmp"
        alt_dirs = ["/var/nydus/cache"]
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_some());

        let backend = config.backend.as_ref().unwrap();
        assert_eq!(&backend.backend_type, "localfs");
        assert!(backend.localfs.is_some());

        let localfs = backend.localfs.as_ref().unwrap();
        assert_eq!(&localfs.blob_file, "/tmp/nydus.blob.data");
        assert_eq!(&localfs.dir, "/tmp");
        assert_eq!(&localfs.alt_dirs[0], "/var/nydus/cache");
    }

    #[test]
    fn test_v2_backend_oss() {
        let content = r#"version=2
        [backend]
        type = "oss"
        [backend.oss]
        endpoint = "my_endpoint"
        bucket_name = "my_bucket_name"
        object_prefix = "my_object_prefix"
        access_key_id = "my_access_key_id"
        access_key_secret = "my_access_key_secret"
        scheme = "http"
        skip_verify = true
        timeout = 10
        connect_timeout = 10
        retry_limit = 5
        [backend.oss.proxy]
        url = "localhost:6789"
        ping_url = "localhost:6789/ping"
        fallback = true
        check_interval = 10
        use_http = true
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_some());
        assert!(config.rafs.is_none());

        let backend = config.backend.as_ref().unwrap();
        assert_eq!(&backend.backend_type, "oss");
        assert!(backend.oss.is_some());

        let oss = backend.oss.as_ref().unwrap();
        assert_eq!(&oss.endpoint, "my_endpoint");
        assert_eq!(&oss.bucket_name, "my_bucket_name");
        assert_eq!(&oss.object_prefix, "my_object_prefix");
        assert_eq!(&oss.access_key_id, "my_access_key_id");
        assert_eq!(oss.access_key_secret.expose(), "my_access_key_secret");
        assert_eq!(&oss.scheme, "http");
        assert!(oss.skip_verify);
        assert_eq!(oss.timeout, 10);
        assert_eq!(oss.connect_timeout, 10);
        assert_eq!(oss.retry_limit, 5);
        assert_eq!(&oss.proxy.url, "localhost:6789");
        assert_eq!(&oss.proxy.ping_url, "localhost:6789/ping");
        assert_eq!(oss.proxy.check_interval, 10);
        assert!(oss.proxy.fallback);
        assert!(oss.proxy.use_http);
    }

    #[test]
    fn test_v2_backend_registry() {
        let content = r#"version=2
        [backend]
        type = "registry"
        [backend.registry]
        scheme = "http"
        host = "localhost"
        repo = "nydus"
        auth = "auth"
        skip_verify = true
        timeout = 10
        connect_timeout = 10
        retry_limit = 5
        registry_token = "bear_token"
        blob_url_scheme = "https"
        blob_redirected_host = "redirect.registry.com"
        [backend.registry.proxy]
        url = "localhost:6789"
        ping_url = "localhost:6789/ping"
        fallback = true
        check_interval = 10
        use_http = true
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_some());
        assert!(config.rafs.is_none());

        let backend = config.backend.as_ref().unwrap();
        assert_eq!(&backend.backend_type, "registry");
        assert!(backend.registry.is_some());

        let registry = backend.registry.as_ref().unwrap();
        assert_eq!(&registry.scheme, "http");
        assert_eq!(&registry.host, "localhost");
        assert_eq!(&registry.repo, "nydus");
        assert_eq!(registry.auth.as_ref().unwrap().expose(), "auth");
        assert!(registry.skip_verify);
        assert_eq!(registry.timeout, 10);
        assert_eq!(registry.connect_timeout, 10);
        assert_eq!(registry.retry_limit, 5);
        assert_eq!(
            registry.registry_token.as_ref().unwrap().expose(),
            "bear_token"
        );
        assert_eq!(registry.blob_url_scheme, "https");
        assert_eq!(registry.blob_redirected_host, "redirect.registry.com");

        assert_eq!(&registry.proxy.url, "localhost:6789");
        assert_eq!(&registry.proxy.ping_url, "localhost:6789/ping");
        assert_eq!(registry.proxy.check_interval, 10);
        assert!(registry.proxy.fallback);
        assert!(registry.proxy.use_http);
    }

    #[test]
    fn test_v2_cache() {
        let content = r#"version=2
        [cache]
        type = "filecache"
        compressed = true
        validate = true
        [cache.filecache]
        work_dir = "/tmp"
        [cache.fanotify]
        work_dir = "./"
        mountpoint = "/mnt"
        [cache.prefetch]
        enable = true
        threads = 8
        batch_size = 1000000
        bandwidth_limit = 10000000
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_none());
        assert!(config.rafs.is_none());
        assert!(config.cache.is_some());

        let cache = config.cache.as_ref().unwrap();
        assert_eq!(&cache.cache_type, "filecache");
        assert!(cache.cache_compressed);
        assert!(cache.cache_validate);
        let filecache = cache.file_cache.as_ref().unwrap();
        assert_eq!(&filecache.work_dir, "/tmp");
        let fanotify = cache.fanotify.as_ref().unwrap();
        assert_eq!(&fanotify.work_dir, "./");

        let prefetch = &cache.prefetch;
        assert!(prefetch.enable);
        assert_eq!(prefetch.threads_count, 8);
        assert_eq!(prefetch.batch_size, 1000000);
        assert_eq!(prefetch.bandwidth_limit, 10000000);
    }

    #[test]
    fn test_v2_rafs() {
        let content = r#"version=2
        [rafs]
        mode = "direct"
        batch_size = 1000000
        validate = true
        enable_xattr = true
        iostats_files = true
        access_pattern = true
        latest_read_files = true
        [rafs.prefetch]
        enable = true
        threads = 4
        batch_size = 1000000
        bandwidth_limit = 10000000
        prefetch_all = true
        "#;
        let config: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert!(config.backend.is_none());
        assert!(config.cache.is_none());
        assert!(config.rafs.is_some());

        let rafs = config.rafs.as_ref().unwrap();
        assert_eq!(&rafs.mode, "direct");
        assert_eq!(rafs.user_io_batch_size, 1000000);
        assert!(rafs.validate);
        assert!(rafs.enable_xattr);
        assert!(rafs.iostats_files);
        assert!(rafs.access_pattern);
        assert!(rafs.latest_read_files);
        assert!(rafs.prefetch.enable);
        assert_eq!(rafs.prefetch.threads_count, 4);
        assert_eq!(rafs.prefetch.batch_size, 1000000);
        assert_eq!(rafs.prefetch.bandwidth_limit, 10000000);
        assert!(rafs.prefetch.prefetch_all)
    }

    #[test]
    fn test_v2_blob_cache_entry() {
        let content = r#"version=2
        id = "my_id"
        metadata_path = "meta_path"
        [backend]
        type = "localfs"
        [backend.localfs]
        blob_file = "/tmp/nydus.blob.data"
        dir = "/tmp"
        alt_dirs = ["/var/nydus/cache"]
        [cache]
        type = "filecache"
        compressed = true
        validate = true
        [cache.filecache]
        work_dir = "/tmp"
        "#;
        let config: BlobCacheEntryConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert_eq!(&config.id, "my_id");
        assert_eq!(config.metadata_path.as_ref().unwrap(), "meta_path");

        let backend = &config.backend;
        assert_eq!(&backend.backend_type, "localfs");
        assert!(backend.localfs.is_some());

        let localfs = backend.localfs.as_ref().unwrap();
        assert_eq!(&localfs.blob_file, "/tmp/nydus.blob.data");
        assert_eq!(&localfs.dir, "/tmp");
        assert_eq!(&localfs.alt_dirs[0], "/var/nydus/cache");
    }

    #[test]
    fn test_sample_config_file() {
        let content = r#"{
            "device": {
                "backend": {
                    "type": "localfs",
                    "config": {
                        "dir": "/tmp/AM7TxD/blobs",
                        "readahead": true
                    }
                },
                "cache": {
                    "type": "blobcache",
                    "compressed": true,
                    "config": {
                        "work_dir": "/tmp/AM7TxD/cache"
                    }
                }
            },
            "mode": "cached",
            "digest_validate": true,
            "iostats_files": false
        }
        "#;
        let config = ConfigV2::from_str(content).unwrap();
        assert_eq!(&config.id, "");
    }

    #[test]
    fn test_snapshotter_sample_config() {
        let content = r#"
        {
            "device": {
                "backend": {
                    "type": "registry",
                    "config": {
                        "readahead": false,
                        "host": "localhost",
                        "repo": "vke/golang",
                        "auth": "",
                        "scheme": "https",
                        "proxy": {
                            "fallback": false
                        },
                        "timeout": 5,
                        "connect_timeout": 5,
                        "retry_limit": 2
                    }
                },
                "cache": {
                    "type": "blobcache",
                    "compressed": true,
                    "config": {
                        "work_dir": "/var/lib/containerd/io.containerd.snapshotter.v1.nydus/cache",
                        "disable_indexed_map": false
                    }
                }
            },
            "mode": "direct",
            "digest_validate": false,
            "enable_xattr": true,
            "fs_prefetch": {
                "enable": true,
                "prefetch_all": true,
                "threads_count": 8,
                "merging_size": 1048576,
                "bandwidth_rate": 0
            }
        }
        "#;
        let config = ConfigV2::from_str(content).unwrap();
        assert_eq!(&config.id, "");
    }

    #[test]
    fn test_backend_http_proxy_config() {
        let config =
            r#"{"version":2,"backend":{"type":"http-proxy","http-proxy":{"addr":"/tmp"}}}"#;
        let config = ConfigV2::from_str(config).unwrap();
        let backend = config.backend.unwrap();
        assert_eq!(&backend.backend_type, "http-proxy");
        assert_eq!(&backend.http_proxy.unwrap().addr, "/tmp");
    }

    #[test]
    fn test_new_localfs() {
        let config = ConfigV2::new_localfs("id1", "./").unwrap();
        assert_eq!(&config.id, "id1");
        assert_eq!(config.backend.as_ref().unwrap().backend_type, "localfs");
    }

    #[test]
    fn test_update_registry_auth_info() {
        let config = r#"
        {
            "device": {
              "id": "test",
              "backend": {
                "type": "registry",
                "config": {
                    "readahead": false,
                    "host": "docker.io",
                    "repo": "library/nginx",
                    "scheme": "https",
                    "proxy": {
                        "fallback": false
                    },
                    "timeout": 5,
                    "connect_timeout": 5,
                    "retry_limit": 8
                }
              }
            },
            "mode": "direct",
            "digest_validate": false,
            "enable_xattr": true,
            "fs_prefetch": {
              "enable": true,
              "threads_count": 10,
              "merging_size": 131072,
              "bandwidth_rate": 10485760
            }
          }"#;

        let mut rafs_config = ConfigV2::from_str(config).unwrap();
        let test_auth = "test_auth".to_string();

        rafs_config.update_registry_auth_info(&Some(test_auth.clone()));

        let backend = rafs_config.backend.unwrap();
        let registry = backend.registry.unwrap();
        let auth = registry.auth.unwrap();
        assert_eq!(auth.expose(), test_auth);
    }

    #[test]
    fn test_config2_error() {
        let content_bad_version = r#"version=3
        "#;
        let cfg: ConfigV2 = toml::from_str(content_bad_version).unwrap();
        assert!(!cfg.validate());
        let cfg = ConfigV2::new("id");
        assert!(cfg.get_backend_config().is_err());
        assert!(cfg.get_cache_config().is_err());
        assert!(cfg.get_rafs_config().is_err());
        assert!(cfg.get_cache_working_directory().is_err());

        let content = r#"version=2
            [cache]
            type = "filecache"
            [cache.filecache]
            work_dir = "/tmp"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(cfg.get_cache_working_directory().unwrap(), "/tmp");

        let content = r#"version=2
            [cache]
            type = "filecache"
            [cache.filecache]
            work_dir = "./foo"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert_eq!(cfg.get_cache_working_directory().unwrap(), "./foo");

        let content = r#"version=2
            [cache]
            type = "bar"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.get_cache_working_directory().is_err());

        let content = r#"
            foo-bar-xxxx
        "#;
        assert!(toml::from_str::<ConfigV2>(content).is_err());
    }

    #[test]
    fn test_backend_config_valid() {
        let mut cfg = BackendConfigV2 {
            backend_type: "localdisk".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());
        cfg.localdisk = Some(LocalDiskConfig {
            device_path: "".to_string(),
            disable_gpt: true,
        });
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "localfs".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "oss".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "s3".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "register".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "http-proxy".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = BackendConfigV2 {
            backend_type: "foobar".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());
    }

    fn get_config(backend_type: &str) {
        let mut cfg: BackendConfigV2 = BackendConfigV2::default();
        assert!(cfg.get_localdisk_config().is_err());

        cfg.backend_type = backend_type.to_string();
        assert!(cfg.get_localdisk_config().is_err());
    }

    #[test]
    fn test_get_config() {
        get_config("localdisk");
        get_config("localfs");
        get_config("oss");
        get_config("s3");
        get_config("register");
        get_config("http-proxy");
    }

    #[test]
    fn test_cache_config_valid() {
        let cfg = CacheConfigV2 {
            cache_type: "blobcache".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = CacheConfigV2 {
            cache_type: "filecache".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());

        let cfg = CacheConfigV2 {
            cache_type: "dummycache".to_string(),
            ..Default::default()
        };
        assert!(cfg.validate());

        let cfg = CacheConfigV2 {
            cache_type: "foobar".to_string(),
            ..Default::default()
        };
        assert!(!cfg.validate());
    }

    #[test]
    fn test_get_filecache_config() {
        let mut cfg = CacheConfigV2::default();
        assert!(cfg.get_filecache_config().is_err());
        cfg.cache_type = "filecache".to_string();
        assert!(cfg.get_filecache_config().is_err());
    }

    #[test]
    fn test_fanotify_get_work_dir() {
        let mut cfg = FanotifyConfig::default();
        assert!(cfg.get_work_dir().is_err());
        cfg.work_dir = ".".to_string();
        assert!(cfg.get_work_dir().is_ok());
        cfg.work_dir = "foobar".to_string();
        let res = cfg.get_work_dir().is_ok();
        fs::remove_dir_all("foobar").unwrap();
        assert!(res);
    }

    #[test]
    fn test_config_v2_from_file() {
        let content = r#"version=2
            [cache]
            type = "filecache"
            [cache.filecache]
            work_dir = "/tmp"
        "#;
        if fs::write("test_config_v2_from_file.cfg", content).is_ok() {
            let res = ConfigV2::from_file("test_config_v2_from_file.cfg").is_ok();
            fs::remove_file("test_config_v2_from_file.cfg").unwrap();
            assert!(res);
        } else {
            assert!(ConfigV2::from_file("test_config_v2_from_file.cfg").is_err());
        }
    }

    #[test]
    fn test_blob_cache_entry_v2_from_file() {
        let content = r#"version=2
        id = "my_id"
        metadata_path = "meta_path"
        [backend]
        type = "localfs"
        [backend.localfs]
        blob_file = "/tmp/nydus.blob.data"
        dir = "/tmp"
        alt_dirs = ["/var/nydus/cache"]
        [cache]
        type = "filecache"
        compressed = true
        validate = true
        [cache.filecache]
        work_dir = "/tmp"
        "#;
        if fs::write("test_blob_cache_entry_v2_from_file.cfg", content).is_ok() {
            let res =
                BlobCacheEntryConfigV2::from_file("test_blob_cache_entry_v2_from_file.cfg").is_ok();
            fs::remove_file("test_blob_cache_entry_v2_from_file.cfg").unwrap();
            assert!(res);
        } else {
            assert!(ConfigV2::from_file("test_blob_cache_entry_v2_from_file.cfg").is_err());
        }
    }

    #[test]
    fn test_blob_cache_valid() {
        let err_version_content = r#"version=1"#;

        let config: BlobCacheEntryConfigV2 = toml::from_str(err_version_content).unwrap();
        assert!(!config.validate());

        let content = r#"version=2
        id = "my_id"
        metadata_path = "meta_path"
        [backend]
        type = "localfs"
        [backend.localfs]
        blob_file = "/tmp/nydus.blob.data"
        dir = "/tmp"
        alt_dirs = ["/var/nydus/cache"]
        [cache]
        type = "filecache"
        compressed = true
        validate = true
        [cache.filecache]
        work_dir = "/tmp"
        "#;

        let config: BlobCacheEntryConfigV2 = toml::from_str(content).unwrap();
        assert!(config.validate());
    }

    #[test]
    fn test_blob_from_str() {
        let content = r#"version=2
        id = "my_id"
        metadata_path = "meta_path"
        [backend]
        type = "localfs"
        [backend.localfs]
        blob_file = "/tmp/nydus.blob.data"
        dir = "/tmp"
        alt_dirs = ["/var/nydus/cache"]
        [cache]
        type = "filecache"
        compressed = true
        validate = true
        [cache.filecache]
        work_dir = "/tmp"
        "#;

        let config: BlobCacheEntryConfigV2 = BlobCacheEntryConfigV2::from_str(content).unwrap();
        assert_eq!(config.version, 2);
        assert_eq!(config.id, "my_id");
        assert_eq!(config.backend.localfs.unwrap().dir, "/tmp");
        assert_eq!(config.cache.file_cache.unwrap().work_dir, "/tmp");
        let content = r#"
            {
                "version": 2,
                "id": "my_id",
                "backend": {
                    "type": "localfs",
                    "localfs": {
                        "dir": "/tmp"
                    }
                }
            }
        "#;
        let config: BlobCacheEntryConfigV2 = BlobCacheEntryConfigV2::from_str(content).unwrap();

        assert_eq!(config.version, 2);
        assert_eq!(config.id, "my_id");
        assert_eq!(config.backend.localfs.unwrap().dir, "/tmp");

        let content = r#"foobar"#;
        assert!(BlobCacheEntryConfigV2::from_str(content).is_err());
    }

    #[test]
    fn test_blob_cache_entry_from_file() {
        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "localfs",
                "backend_config": {},
                "cache_type": "filecache",
                "cache_config": {},
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        if fs::write("test_blob_cache_entry_from_file.cfg", content).is_ok() {
            let res = BlobCacheEntry::from_file("test_blob_cache_entry_from_file.cfg").is_ok();
            fs::remove_file("test_blob_cache_entry_from_file.cfg").unwrap();
            assert!(res);
        } else {
            assert!(ConfigV2::from_file("test_blob_cache_entry_from_file.cfg").is_err());
        }
    }

    #[test]
    fn test_blob_cache_entry_valid() {
        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "localfs",
                "backend_config": {},
                "cache_type": "filecache",
                "cache_config": {},
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        let mut cfg = BlobCacheEntry::from_str(content).unwrap();
        cfg.blob_type = "foobar".to_string();
        assert!(!cfg.validate());

        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "domain_id": "domain1"
        }"#;
        let cfg = BlobCacheEntry::from_str(content).unwrap();
        assert!(cfg.validate());
    }

    #[test]
    fn test_blob_cache_entry_from_str() {
        let content = r#"{
            "type": "bootstrap",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "localfs",
                "backend_config": {},
                "cache_type": "filecache",
                "cache_config": {},
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        assert!(BlobCacheEntry::from_str(content).is_ok());
        let content = r#"{
            "type": "foobar",
            "id": "blob1",
            "config": {
                "id": "cache1",
                "backend_type": "foobar",
                "backend_config": {},
                "cache_type": "foobar",
                "cache_config": {},
                "metadata_path": "/tmp/metadata1"
            },
            "domain_id": "domain1"
        }"#;
        assert!(BlobCacheEntry::from_str(content).is_err());

        let content = r#"foobar"#;
        assert!(BlobCacheEntry::from_str(content).is_err());
    }

    #[test]
    fn test_default_value() {
        assert!(default_true());
        assert_eq!(default_prefetch_batch_size(), 1024 * 1024);
        assert_eq!(default_prefetch_threads_count(), 8);
    }

    #[test]
    fn test_clone_without_secrets() {
        let content = r#"version=2
        [backend]
        type = "oss"
        [backend.oss]
        endpoint = "my_endpoint"
        bucket_name = "my_bucket"
        access_key_id = "my_ak_id"
        access_key_secret = "my_ak_secret"
        [backend.registry]
        host = "localhost"
        repo = "nydus"
        auth = "my_auth_token"
        registry_token = "my_bearer_token"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        let clean = cfg.clone_without_secrets();

        // Secrets must be erased.
        let backend = clean.backend.as_ref().unwrap();
        let oss = backend.oss.as_ref().unwrap();
        assert!(oss.access_key_id.is_empty());
        assert!(oss.access_key_secret.is_empty());
        // Non-secret field must be preserved.
        assert_eq!(&oss.endpoint, "my_endpoint");

        let registry = backend.registry.as_ref().unwrap();
        assert!(registry.auth.is_none());
        assert!(registry.registry_token.is_none());
        // Non-secret field must be preserved.
        assert_eq!(&registry.host, "localhost");

        // Original must be untouched.
        let orig_backend = cfg.backend.as_ref().unwrap();
        assert_eq!(
            &orig_backend.oss.as_ref().unwrap().access_key_id,
            "my_ak_id"
        );
    }

    /// A proxy URL may carry credentials (`nydusify` passes the environment's proxy on).
    #[test]
    fn test_clone_without_secrets_strips_proxy_credentials() {
        let content = r#"version=2
        [backend]
        type = "registry"
        [backend.registry]
        host = "localhost"
        repo = "nydus"
        [backend.registry.proxy]
        url = "http://user:secret@proxy.local:3128"
        ping_url = "http://user:secret@proxy.local:3128/ping"
        [backend.oss]
        endpoint = "e"
        bucket_name = "b"
        [backend.oss.proxy]
        url = "http://u:oss-secret@proxy.local:3128"
        [backend.s3]
        endpoint = "e"
        bucket_name = "b"
        region = "r"
        [backend.s3.proxy]
        url = "http://u:s3-secret@proxy.local:3128"
        [backend.http-proxy]
        addr = "http://upstream.local"
        [backend.http-proxy.proxy]
        url = "http://u:hp-secret@proxy.local:3128"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        let clean = serde_json::to_string(&cfg.clone_without_secrets()).unwrap();
        assert!(!clean.contains("secret@"), "{clean}");
        let registry = cfg
            .clone_without_secrets()
            .backend
            .unwrap()
            .registry
            .unwrap();
        assert_eq!(registry.proxy.url, "http://proxy.local:3128");
        assert_eq!(registry.proxy.ping_url, "http://proxy.local:3128/ping");
    }

    #[test]
    fn test_clone_without_secrets_no_backend() {
        let cfg = ConfigV2::new("id1");
        // Should not panic even when backend is None.
        let clean = cfg.clone_without_secrets();
        assert!(clean.backend.is_none());
    }

    #[test]
    fn test_is_chunk_validation_enabled() {
        // Both absent → false.
        let cfg = ConfigV2::new("id1");
        assert!(!cfg.is_chunk_validation_enabled());

        // Only cache.validate = true → true.
        let content = r#"version=2
        [cache]
        type = "filecache"
        validate = true
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.is_chunk_validation_enabled());

        // Only rafs.validate = true → true.
        let content = r#"version=2
        [rafs]
        validate = true
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.is_chunk_validation_enabled());

        // Both false → false.
        let content = r#"version=2
        [cache]
        type = "filecache"
        validate = false
        [rafs]
        validate = false
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(!cfg.is_chunk_validation_enabled());
    }

    #[test]
    fn test_is_fanotify_cache() {
        // No cache → false.
        let cfg = ConfigV2::new("id1");
        assert!(!cfg.is_fanotify_cache());

        // Cache with fanotify sub-config → true.
        let content = r#"version=2
        [cache]
        type = "fanotify"
        [cache.fanotify]
        work_dir = "/tmp"
        mountpoint = "/mnt"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.is_fanotify_cache());

        // Cache with filecache sub-config → false.
        let content = r#"version=2
        [cache]
        type = "filecache"
        [cache.filecache]
        work_dir = "/tmp"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(!cfg.is_fanotify_cache());
    }

    #[test]
    fn test_get_cache_working_directory_missing_sub_config() {
        // filecache type but no [cache.filecache] section → error.
        let content = r#"version=2
        [cache]
        type = "filecache"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.get_cache_working_directory().is_err());

        // filecache type but no [cache.filecache] section → error.
        let content = r#"version=2
        [cache]
        type = "filecache"
        "#;
        let cfg: ConfigV2 = toml::from_str(content).unwrap();
        assert!(cfg.get_cache_working_directory().is_err());
    }

    #[test]
    fn test_backend_get_config_success_and_type_mismatch() {
        // localdisk: success path and "wrong accessor" path.
        let cfg = BackendConfigV2 {
            backend_type: "localdisk".to_string(),
            localdisk: Some(LocalDiskConfig {
                device_path: "/dev/sda".to_string(),
                disable_gpt: false,
            }),
            ..Default::default()
        };
        assert!(cfg.get_localdisk_config().is_ok());
        // Wrong accessor on localdisk config → wrong-type error.
        assert!(cfg.get_localfs_config().is_err());

        // localfs: success path.
        let cfg = BackendConfigV2 {
            backend_type: "localfs".to_string(),
            localfs: Some(LocalFsConfig {
                dir: "/tmp".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cfg.get_localfs_config().is_ok());
        assert!(cfg.get_oss_config().is_err());

        // oss: success path.
        let cfg = BackendConfigV2 {
            backend_type: "oss".to_string(),
            oss: Some(OssConfig {
                endpoint: "ep".to_string(),
                bucket_name: "bkt".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cfg.get_oss_config().is_ok());
        assert!(cfg.get_s3_config().is_err());

        // s3: success path.
        let cfg = BackendConfigV2 {
            backend_type: "s3".to_string(),
            s3: Some(S3Config {
                region: "us-east-1".to_string(),
                bucket_name: "bkt".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cfg.get_s3_config().is_ok());
        assert!(cfg.get_registry_config().is_err());

        // registry: success path.
        let cfg = BackendConfigV2 {
            backend_type: "registry".to_string(),
            registry: Some(RegistryConfig {
                host: "localhost".to_string(),
                repo: "nydus".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cfg.get_registry_config().is_ok());
        assert!(cfg.get_http_proxy_config().is_err());

        // http-proxy: success path.
        let cfg = BackendConfigV2 {
            backend_type: "http-proxy".to_string(),
            http_proxy: Some(HttpProxyConfig {
                addr: "http://localhost:8080".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(cfg.get_http_proxy_config().is_ok());
        assert!(cfg.get_localdisk_config().is_err());
    }

    #[test]
    fn test_backend_get_config_correct_type_missing_sub_config() {
        // Correct type, but the sub-config struct is None. The two failure modes of these
        // getters used to be `InvalidInput` and `InvalidData`, which is not a distinction
        // anyone could act on; now they name the section that is missing.
        fn cfg(backend_type: &str) -> BackendConfigV2 {
            BackendConfigV2 {
                backend_type: backend_type.to_string(),
                ..Default::default()
            }
        }

        assert!(matches!(
            cfg("localdisk").get_localdisk_config().unwrap_err(),
            ConfigError::Missing("backend.localdisk")
        ));
        assert!(matches!(
            cfg("localfs").get_localfs_config().unwrap_err(),
            ConfigError::Missing("backend.localfs")
        ));
        assert!(matches!(
            cfg("oss").get_oss_config().unwrap_err(),
            ConfigError::Missing("backend.oss")
        ));
        assert!(matches!(
            cfg("s3").get_s3_config().unwrap_err(),
            ConfigError::Missing("backend.s3")
        ));
        assert!(matches!(
            cfg("registry").get_registry_config().unwrap_err(),
            ConfigError::Missing("backend.registry")
        ));
        assert!(matches!(
            cfg("http-proxy").get_http_proxy_config().unwrap_err(),
            ConfigError::Missing("backend.http-proxy")
        ));
    }

    #[test]
    fn test_backend_get_config_wrong_type_names_the_value() {
        // The whole point of the typed error: the message says what was configured and what
        // was expected, instead of `ErrorKind::InvalidInput`.
        let cfg = BackendConfigV2 {
            backend_type: "localfs".to_string(),
            ..Default::default()
        };
        let err = cfg.get_oss_config().unwrap_err();
        assert!(matches!(
            &err,
            ConfigError::InvalidValue { field: "backend.type", value, .. } if value == "localfs"
        ));
        assert_eq!(
            err.to_string(),
            "invalid value `localfs` for `backend.type`: expected `oss`"
        );
    }

    #[test]
    fn test_config_error_converts_to_io_error() {
        // The compatibility shim for callers still on `io::Error` must not swallow the
        // message, and must keep the OS error kind where there is one.
        let err: std::io::Error = ConfigError::Missing("cache").into();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "missing configuration section `cache`");

        let err: std::io::Error = ConfigError::Io {
            path: "/no/such/path".to_string(),
            source: std::io::Error::from_raw_os_error(libc::ENOENT),
        }
        .into();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn test_config_file_size_limit() {
        let file = TempFile::new().unwrap();
        std::fs::write(
            file.as_path(),
            vec![b' '; MAX_CONFIG_FILE_SIZE as usize + 1],
        )
        .unwrap();

        let err = ConfigV2::from_file(file.as_path()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TooLarge {
                size,
                limit: MAX_CONFIG_FILE_SIZE,
                ..
            } if size == MAX_CONFIG_FILE_SIZE + 1
        ));

        // A path that does not exist is an I/O failure naming the path, not a parse failure.
        let absent = file.as_path().with_extension("absent");
        let err = ConfigV2::from_file(&absent).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Io { path, .. } if path == &absent.display().to_string())
        );
    }

    #[test]
    fn test_backend_config_try_from() {
        let config = BackendConfig {
            backend_type: "localdisk".to_string(),
            backend_config: serde_json::to_value(LocalDiskConfig::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_ok());

        let config = BackendConfig {
            backend_type: "localfs".to_string(),
            backend_config: serde_json::to_value(LocalFsConfig::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_ok());

        let config = BackendConfig {
            backend_type: "oss".to_string(),
            backend_config: serde_json::to_value(OssConfig::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_ok());

        let config = BackendConfig {
            backend_type: "s3".to_string(),
            backend_config: serde_json::to_value(S3Config::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_ok());

        let config = BackendConfig {
            backend_type: "registry".to_string(),
            backend_config: serde_json::to_value(RegistryConfig::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_ok());

        let config = BackendConfig {
            backend_type: "foobar".to_string(),
            backend_config: serde_json::to_value(LocalDiskConfig::default()).unwrap(),
        };
        assert!(BackendConfigV2::try_from(&config).is_err());
    }
}
