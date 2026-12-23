// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Nydus containerd remote snapshotter (Rust rewrite).
//!
//! This crate implements a containerd proxy-plugin snapshotter that manages Nydus/RAFS
//! container image overlays. It links the `nydus-service` crate in-process so that
//! the snapshotter and nydusd functionality ship as a single binary.
//!
//! # Architecture
//!
//! ```text
//! containerd ──gRPC──▶ Snapshotter ──▶ Overlay Engine
//!                           │               │
//!                     Daemon Supervisor   RAFS metadata
//!                           │               │
//!                    ┌──────┴──────┐    BlobCacheMgr
//!                    │  nydus-service (linked)
//!                    │  ┌────────────────────────┐
//!                    │  │ fanotify │ fusedev │ blk │
//!                    │  └────────────────────────┘
//!                    └─────────────────────────────┘
//! ```
//!
//! The snapshotter prefers the **fanotify** pre-content backend (Linux ≥ 6.14) and
//! falls back to **fusedev** when the kernel lacks `FAN_CLASS_PRE_CONTENT` support.
//! There is deliberately no **fscache** backend; do not add one.
//!
//! See [`ARCHITECTURE.md`] in the repository root for the full design document.

#![deny(warnings)]
#![warn(clippy::all)]

pub mod access_tracer;
pub mod auto_accel_oci;
pub mod auto_accel_sidecar;
pub mod auto_zran;
pub mod cache;
pub mod cgroup;
pub mod config;
pub mod containerd_api;
pub mod containerd_grpc;
pub mod containerd_lookup;
pub mod containerd_transfer;
pub mod content_store;
pub mod daemon;
pub mod failover;
pub mod fdstore;
pub(crate) mod go_json;
pub mod grpc;
pub mod layout;
pub mod local_accel;
#[cfg(target_os = "linux")]
pub mod memory_pressure;
pub mod metrics;
#[cfg(feature = "migrate")]
pub mod migrate;
pub mod nri;
pub mod nri_ttrpc;
pub mod overlay;
pub mod peer_mirror;
pub mod peer_mirror_selfcheck;
pub mod prefetch_profile;
pub mod probe;
pub mod recon;
pub mod retention;
pub mod source;
pub mod store;
pub mod sysctl;
#[cfg(test)]
mod test_containerd;

/// Crate-local result type; all public APIs return `anyhow::Result`.
pub type Result<T> = anyhow::Result<T>;

/// Version information embedded at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
