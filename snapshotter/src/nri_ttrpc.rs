// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Native containerd NRI transport.
//!
//! An NRI plugin holds one Unix-socket connection to containerd and is the client that opens it
//! (or inherits it as an fd when containerd launches the plugin). Two ttrpc connections are
//! multiplexed over it: containerd calls the Plugin service on one, the plugin calls the Runtime
//! service on the other. Neither direction needs concurrency, so [`run_plugin`] is one blocking
//! loop over the socket. The protobuf messages are the subset the Nydus plugins read.

use crate::nri::{
    NYDUS_PREFETCH_ANNOTATION, PrefetchHint, SysctlClient, prefetch_hint_from_annotations,
    prefetch_hints_from_json,
};
use anyhow::{Context, Result, bail, ensure};
use prost::Message;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use tracing::{debug, info, warn};

const NRI_RUNTIME_SERVICE: &str = "nri.pkg.api.v1alpha1.Runtime";

/// Multiplexed connection on which containerd calls the plugin.
const PLUGIN_CONN: u32 = 1;
/// Multiplexed connection on which the plugin calls containerd.
const RUNTIME_CONN: u32 = 2;

const TTRPC_HEADER_LEN: usize = 10;
const TTRPC_MAX_MESSAGE: usize = 4 << 20;
const TTRPC_REQUEST: u8 = 1;
const TTRPC_RESPONSE: u8 = 2;
/// gRPC status codes.
const INVALID_ARGUMENT: i32 = 3;
const UNIMPLEMENTED: i32 = 12;

pub const EVENT_RUN_POD_SANDBOX: i32 = 1;
pub const EVENT_START_CONTAINER: i32 = 6;
pub const EVENT_STOP_CONTAINER: i32 = 10;
/// A pod or container that already ran when the plugin connected.
const EVENT_SYNCHRONIZE: i32 = 0;

pub const PREFETCH_IMAGE_ANNOTATION: &str = "containerd.io/nydus-prefetch-image";
pub const CRI_IMAGE_NAME_LABEL: &str = "io.kubernetes.cri.image-name";

/// How a plugin reaches containerd and the snapshotter. containerd launches a pre-installed
/// plugin without arguments and with exactly these `NRI_PLUGIN_*` variables.
#[derive(clap::Args, Clone, Debug)]
pub struct NriArgs {
    /// Run as an NRI plugin and register with containerd on this socket
    /// (containerd's default: /var/run/nri/nri.sock).
    #[arg(long)]
    pub nri_runtime_socket: Option<PathBuf>,

    /// Connected socket inherited from containerd.
    #[arg(long, env = "NRI_PLUGIN_SOCKET", hide = true)]
    pub nri_fd: Option<i32>,

    /// Plugin name to register with NRI.
    #[arg(long, env = "NRI_PLUGIN_NAME")]
    pub name: Option<String>,

    /// Two-digit plugin index to register with NRI.
    #[arg(long, env = "NRI_PLUGIN_IDX")]
    pub idx: Option<String>,
}

impl NriArgs {
    /// The connection to containerd, or `None` when the process does not run as an NRI plugin.
    fn connect(&self) -> Result<Option<UnixStream>> {
        if let Some(fd) = self.nri_fd {
            // SAFETY: F_GETFD only queries the descriptor table.
            let open = fd > 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
            ensure!(open, "NRI_PLUGIN_SOCKET={fd} is not an open descriptor");
            // SAFETY: the fd is open, and containerd passes it to this process to own.
            return Ok(Some(unsafe { UnixStream::from_raw_fd(fd) }));
        }
        let Some(socket) = self.nri_runtime_socket.as_ref() else {
            return Ok(None);
        };
        UnixStream::connect(socket)
            .with_context(|| format!("failed to connect to NRI socket {}", socket.display()))
            .map(Some)
    }
}

/// Plugin configuration containerd reads from `/etc/nri/conf.d/<idx>-<name>.conf`.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginConfig {
    sysctl_socket: Option<PathBuf>,
}

/// Run the prefetch plugin when `args` ask for an NRI plugin: it forwards prefetch annotations of
/// pods and containers to the snapshotter. Returns false when they do not.
pub fn serve_prefetch_plugin(args: &NriArgs, sysctl: SysctlClient) -> Result<bool> {
    let Some(conn) = args.connect()? else {
        return Ok(false);
    };
    run_plugin(
        conn,
        args.name.as_deref().unwrap_or("nydus-prefetchfiles"),
        args.idx.as_deref().unwrap_or("90"),
        &[EVENT_RUN_POD_SANDBOX, EVENT_START_CONTAINER],
        sysctl,
        put_event_hints,
    )?;
    Ok(true)
}

/// Run the optimizer plugin when `args` ask for an NRI plugin: container starts and stops drive
/// the snapshotter's access tracer. On start the tracer attaches to the container's root mount
/// before its process runs; on stop the recorded profile is flushed at once instead of after the
/// tracer's idle time. Returns false when `args` do not ask for a plugin.
pub fn serve_optimizer_plugin(args: &NriArgs, sysctl: SysctlClient) -> Result<bool> {
    let Some(conn) = args.connect()? else {
        return Ok(false);
    };
    run_plugin(
        conn,
        args.name.as_deref().unwrap_or("nydus-optimizer"),
        args.idx.as_deref().unwrap_or("80"),
        &[EVENT_START_CONTAINER, EVENT_STOP_CONTAINER],
        sysctl,
        |sysctl, events| {
            // Containers that already run have read their startup files; only `Synchronize`
            // delivers several.
            let [event] = events else {
                return;
            };
            let Some(container) = event.container.as_ref() else {
                return;
            };
            let Some(image) = container_image_ref(container) else {
                return;
            };
            let result = match event.event {
                EVENT_START_CONTAINER => sysctl
                    .post_access_tracer_start(&image, (container.pid != 0).then_some(container.pid))
                    .map(|r| {
                        info!(
                            image,
                            pid = container.pid,
                            traced = r.rootfs_attached,
                            "container started"
                        )
                    }),
                EVENT_STOP_CONTAINER => sysctl
                    .post_access_tracer_settle(&image)
                    .map(|r| info!(image, flushed = r.flushed, "container stopped")),
                _ => Ok(()),
            };
            if let Err(e) = result {
                warn!(
                    image,
                    error = format!("{e:#}"),
                    "failed to drive the access tracer"
                );
            }
        },
    )?;
    Ok(true)
}

/// Register on `conn` and hand every subscribed event to `on_events` until containerd closes the
/// connection. containerd holds the pod or container operation until the event is answered, and it
/// is answered only after `on_events` returns; `on_events` reports its own failures, because an
/// error answer would fail the operation. The pods and containers that already ran when the plugin
/// connected arrive together, as [`EVENT_SYNCHRONIZE`].
fn run_plugin(
    mut conn: UnixStream,
    name: &str,
    idx: &str,
    events: &[i32],
    mut sysctl: SysctlClient,
    on_events: impl Fn(&SysctlClient, &[StateChangeEvent]),
) -> Result<()> {
    let register = TtrpcRequest {
        service: NRI_RUNTIME_SERVICE.to_string(),
        method: "RegisterPlugin".to_string(),
        payload: RegisterPluginRequest {
            plugin_name: name.to_string(),
            plugin_idx: idx.to_string(),
        }
        .encode_to_vec(),
    };
    write_message(
        &mut conn,
        RUNTIME_CONN,
        1,
        TTRPC_REQUEST,
        &register.encode_to_vec(),
    )
    .context("failed to register with NRI")?;

    let mut buffers = [Vec::new(), Vec::new()];
    while let Some((conn_id, data)) = read_mux_frame(&mut conn)? {
        let Some(buffer) = conn_id
            .checked_sub(PLUGIN_CONN)
            .and_then(|i| buffers.get_mut(i as usize))
        else {
            continue;
        };
        buffer.extend_from_slice(&data);
        while let Some((stream, kind, message)) = take_message(buffer)? {
            match (conn_id, kind) {
                (RUNTIME_CONN, TTRPC_RESPONSE) => {
                    let response = TtrpcResponse::decode(message.as_slice())?;
                    if let Some(status) = response.status.filter(|s| s.code != 0) {
                        bail!("NRI rejected plugin {idx}-{name}: {}", status.message);
                    }
                    info!(name, idx, "registered with NRI");
                }
                (PLUGIN_CONN, TTRPC_REQUEST) => {
                    let request = TtrpcRequest::decode(message.as_slice())?;
                    let response = match handle(&request, events, &mut sysctl, &on_events) {
                        Ok(payload) => TtrpcResponse {
                            status: None,
                            payload,
                        },
                        Err(status) => TtrpcResponse {
                            status: Some(status),
                            payload: Vec::new(),
                        },
                    };
                    write_message(
                        &mut conn,
                        PLUGIN_CONN,
                        stream,
                        TTRPC_RESPONSE,
                        &response.encode_to_vec(),
                    )?;
                }
                _ => {}
            }
        }
    }
    info!("containerd closed the NRI connection");
    Ok(())
}

/// Serve one Plugin call and return the encoded response message.
fn handle(
    request: &TtrpcRequest,
    events: &[i32],
    sysctl: &mut SysctlClient,
    on_events: &impl Fn(&SysctlClient, &[StateChangeEvent]),
) -> Result<Vec<u8>, TtrpcStatus> {
    let invalid = |message: String| TtrpcStatus {
        code: INVALID_ARGUMENT,
        message,
    };
    let payload = request.payload.as_slice();
    // containerd sends pod and container events either as StateChange or, for StopContainer and
    // in newer NRI releases, as a call named after the event.
    let event = match request.method.as_str() {
        "Configure" => {
            let configure =
                ConfigureRequest::decode(payload).map_err(|e| invalid(e.to_string()))?;
            let config: PluginConfig =
                toml::from_str(&configure.config).map_err(|e| invalid(e.to_string()))?;
            if let Some(socket) = config.sysctl_socket {
                *sysctl = SysctlClient::new(socket);
            }
            return Ok(ConfigureResponse {
                events: event_mask(events),
            }
            .encode_to_vec());
        }
        "Synchronize" => {
            let state = SynchronizeRequest::decode(payload).map_err(|e| invalid(e.to_string()))?;
            let pods = state.pods.into_iter().map(|pod| StateChangeEvent {
                event: EVENT_SYNCHRONIZE,
                pod: Some(pod),
                container: None,
            });
            let containers = state
                .containers
                .into_iter()
                .map(|container| StateChangeEvent {
                    event: EVENT_SYNCHRONIZE,
                    pod: None,
                    container: Some(container),
                });
            on_events(sysctl, &pods.chain(containers).collect::<Vec<_>>());
            // containerd splits a large state over several calls and disconnects a plugin that
            // does not echo `more`.
            return Ok(SynchronizeResponse { more: state.more }.encode_to_vec());
        }
        "StateChange" => StateChangeEvent::decode(payload).map_err(|e| invalid(e.to_string()))?,
        "RunPodSandbox" => named_event(EVENT_RUN_POD_SANDBOX, payload)?,
        "StartContainer" => named_event(EVENT_START_CONTAINER, payload)?,
        "StopContainer" => named_event(EVENT_STOP_CONTAINER, payload)?,
        "Shutdown" => return Ok(Vec::new()),
        method => {
            return Err(TtrpcStatus {
                code: UNIMPLEMENTED,
                message: format!("method {method} is not implemented"),
            });
        }
    };
    debug!(event = event.event, "NRI event");
    on_events(sysctl, &[event]);
    Ok(Vec::new())
}

fn named_event(event: i32, payload: &[u8]) -> Result<StateChangeEvent, TtrpcStatus> {
    let request = PodContainerRequest::decode(payload).map_err(|e| TtrpcStatus {
        code: INVALID_ARGUMENT,
        message: e.to_string(),
    })?;
    Ok(StateChangeEvent {
        event,
        pod: request.pod,
        container: request.container,
    })
}

/// Read one frame of the multiplexed connection, or `None` once containerd has closed it.
fn read_mux_frame(conn: &mut UnixStream) -> Result<Option<(u32, Vec<u8>)>> {
    let mut header = [0u8; 8];
    match conn.read_exact(&mut header) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e).context("failed to read from NRI"),
    }
    let conn_id = be_u32(&header[..4]);
    let len = be_u32(&header[4..]) as usize;
    ensure!(
        len <= TTRPC_HEADER_LEN + TTRPC_MAX_MESSAGE,
        "oversized NRI frame of {len} bytes"
    );
    let mut data = vec![0u8; len];
    conn.read_exact(&mut data)
        .context("failed to read from NRI")?;
    Ok(Some((conn_id, data)))
}

/// Split the next complete ttrpc message off `buffer`: its stream id, type and body.
fn take_message(buffer: &mut Vec<u8>) -> Result<Option<(u32, u8, Vec<u8>)>> {
    if buffer.len() < TTRPC_HEADER_LEN {
        return Ok(None);
    }
    let len = be_u32(&buffer[..4]) as usize;
    ensure!(
        len <= TTRPC_MAX_MESSAGE,
        "oversized ttrpc message of {len} bytes"
    );
    if buffer.len() < TTRPC_HEADER_LEN + len {
        return Ok(None);
    }
    let (stream, kind) = (be_u32(&buffer[4..8]), buffer[8]);
    let message = buffer
        .drain(..TTRPC_HEADER_LEN + len)
        .skip(TTRPC_HEADER_LEN);
    Ok(Some((stream, kind, message.collect())))
}

fn write_message(
    conn: &mut UnixStream,
    conn_id: u32,
    stream: u32,
    kind: u8,
    body: &[u8],
) -> std::io::Result<()> {
    let len = body.len() as u32;
    let mut frame = Vec::with_capacity(8 + TTRPC_HEADER_LEN + body.len());
    frame.extend_from_slice(&conn_id.to_be_bytes());
    frame.extend_from_slice(&(TTRPC_HEADER_LEN as u32 + len).to_be_bytes());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(&[kind, 0]);
    frame.extend_from_slice(body);
    conn.write_all(&frame)
}

fn be_u32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |n, b| n << 8 | u32::from(*b))
}

fn event_mask(events: &[i32]) -> i32 {
    events.iter().fold(0, |mask, event| mask | 1 << (event - 1))
}

/// Submit the hints of all `events` in one request: containerd waits for the answer.
fn put_event_hints(sysctl: &SysctlClient, events: &[StateChangeEvent]) {
    let mut hints = Vec::new();
    for event in events {
        match event_hints(event) {
            Ok(found) => hints.extend(found),
            Err(e) => warn!(error = format!("{e:#}"), "ignoring a prefetch annotation"),
        }
    }
    if hints.is_empty() {
        return;
    }
    match sysctl.put_prefetch_hints(&hints) {
        Ok(response) => info!(images = response.images, "submitted prefetch hints"),
        Err(e) => warn!(error = format!("{e:#}"), "failed to submit prefetch hints"),
    }
}

/// The prefetch annotation is a JSON array naming its images, or a plain file list for the image
/// of [`PREFETCH_IMAGE_ANNOTATION`], or else for the container's own image.
fn event_hints(event: &StateChangeEvent) -> Result<Vec<PrefetchHint>> {
    // containerd passes the pod along with every container event.
    let (annotations, own_image) = match (&event.container, &event.pod) {
        (Some(container), _) => (&container.annotations, container_image_ref(container)),
        (None, Some(pod)) => (&pod.annotations, None),
        (None, None) => return Ok(Vec::new()),
    };
    let Some(prefetch) = annotations.get(NYDUS_PREFETCH_ANNOTATION) else {
        return Ok(Vec::new());
    };
    if prefetch.trim_start().starts_with('[') {
        return prefetch_hints_from_json(prefetch);
    }
    let image = annotations
        .get(PREFETCH_IMAGE_ANNOTATION)
        .cloned()
        .or(own_image)
        .with_context(|| {
            format!("{NYDUS_PREFETCH_ANNOTATION} lists files without {PREFETCH_IMAGE_ANNOTATION}")
        })?;
    Ok(prefetch_hint_from_annotations(image, annotations)
        .into_iter()
        .collect())
}

fn container_image_ref(container: &Container) -> Option<String> {
    [
        container.labels.get(CRI_IMAGE_NAME_LABEL),
        container.annotations.get(CRI_IMAGE_NAME_LABEL),
        container.labels.get("containerd.io/image.name"),
        container.annotations.get("containerd.io/image.name"),
        container.labels.get("image"),
        container.annotations.get("image"),
    ]
    .into_iter()
    .flatten()
    .find(|value| !value.trim().is_empty())
    .cloned()
}

#[derive(Clone, PartialEq, Message)]
struct TtrpcRequest {
    #[prost(string, tag = "1")]
    service: String,
    #[prost(string, tag = "2")]
    method: String,
    #[prost(bytes = "vec", tag = "3")]
    payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct TtrpcResponse {
    #[prost(message, optional, tag = "1")]
    status: Option<TtrpcStatus>,
    #[prost(bytes = "vec", tag = "2")]
    payload: Vec<u8>,
}

/// `google.rpc.Status`.
#[derive(Clone, PartialEq, Message)]
struct TtrpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
}

#[derive(Clone, PartialEq, Message)]
struct RegisterPluginRequest {
    #[prost(string, tag = "1")]
    plugin_name: String,
    #[prost(string, tag = "2")]
    plugin_idx: String,
}

#[derive(Clone, PartialEq, Message)]
struct ConfigureRequest {
    #[prost(string, tag = "1")]
    config: String,
}

#[derive(Clone, PartialEq, Message)]
struct ConfigureResponse {
    #[prost(int32, tag = "2")]
    events: i32,
}

#[derive(Clone, PartialEq, Message)]
struct SynchronizeRequest {
    #[prost(message, repeated, tag = "1")]
    pods: Vec<PodSandbox>,
    #[prost(message, repeated, tag = "2")]
    containers: Vec<Container>,
    #[prost(bool, tag = "3")]
    more: bool,
}

#[derive(Clone, PartialEq, Message)]
struct SynchronizeResponse {
    #[prost(bool, tag = "2")]
    more: bool,
}

#[derive(Clone, PartialEq, Message)]
struct StateChangeEvent {
    #[prost(int32, tag = "1")]
    event: i32,
    #[prost(message, optional, tag = "2")]
    pod: Option<PodSandbox>,
    #[prost(message, optional, tag = "3")]
    container: Option<Container>,
}

/// The common layout of `RunPodSandboxRequest`, `StartContainerRequest` and
/// `StopContainerRequest`.
#[derive(Clone, PartialEq, Message)]
struct PodContainerRequest {
    #[prost(message, optional, tag = "1")]
    pod: Option<PodSandbox>,
    #[prost(message, optional, tag = "2")]
    container: Option<Container>,
}

#[derive(Clone, PartialEq, Message)]
struct PodSandbox {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(map = "string, string", tag = "6")]
    annotations: HashMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
struct Container {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(map = "string, string", tag = "5")]
    labels: HashMap<String, String>,
    #[prost(map = "string, string", tag = "6")]
    annotations: HashMap<String, String>,
    #[prost(uint32, tag = "12")]
    pid: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const IMAGE: &str = "registry.local/app:1";

    /// containerd's end of the connection.
    struct Runtime(UnixStream);

    impl Runtime {
        fn read(&mut self) -> (u32, u32, u8, Vec<u8>) {
            let (conn_id, mut data) = read_mux_frame(&mut self.0).unwrap().unwrap();
            let (stream, kind, body) = take_message(&mut data).unwrap().unwrap();
            (conn_id, stream, kind, body)
        }

        fn accept_registration(&mut self) -> RegisterPluginRequest {
            let (conn_id, stream, kind, body) = self.read();
            assert_eq!((conn_id, stream, kind), (RUNTIME_CONN, 1, TTRPC_REQUEST));
            let request = TtrpcRequest::decode(body.as_slice()).unwrap();
            assert_eq!(request.service, "nri.pkg.api.v1alpha1.Runtime");
            assert_eq!(request.method, "RegisterPlugin");
            write_message(&mut self.0, RUNTIME_CONN, stream, TTRPC_RESPONSE, &[]).unwrap();
            RegisterPluginRequest::decode(request.payload.as_slice()).unwrap()
        }

        fn call(&mut self, stream: u32, method: &str, payload: Vec<u8>) -> TtrpcResponse {
            let request = TtrpcRequest {
                service: "nri.pkg.api.v1alpha1.Plugin".to_string(),
                method: method.to_string(),
                payload,
            }
            .encode_to_vec();
            write_message(&mut self.0, PLUGIN_CONN, stream, TTRPC_REQUEST, &request).unwrap();
            let (conn_id, got, kind, body) = self.read();
            assert_eq!((conn_id, got, kind), (PLUGIN_CONN, stream, TTRPC_RESPONSE));
            TtrpcResponse::decode(body.as_slice()).unwrap()
        }
    }

    /// Run a plugin that records its events against `containerd`, a scripted runtime.
    fn with_plugin(containerd: impl FnOnce(Runtime) + Send + 'static) -> Vec<StateChangeEvent> {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runtime = std::thread::spawn(move || containerd(Runtime(theirs)));
        let seen = RefCell::new(Vec::new());
        run_plugin(
            ours,
            "nydus-test",
            "80",
            &[EVENT_START_CONTAINER, EVENT_STOP_CONTAINER],
            SysctlClient::new("/nonexistent"),
            |_, events| seen.borrow_mut().extend_from_slice(events),
        )
        .unwrap();
        runtime.join().unwrap();
        seen.into_inner()
    }

    fn container(id: &str) -> Container {
        Container {
            id: id.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn plugin_registers_and_handles_events_over_one_connection() {
        let events = with_plugin(|mut rt| {
            let register = rt.accept_registration();
            assert_eq!(register.plugin_name, "nydus-test");
            assert_eq!(register.plugin_idx, "80");

            let reply = rt.call(1, "Configure", Vec::new());
            assert_eq!(reply.status, None);
            // containerd/nri sets bit `event - 1`: StartContainer is 5, StopContainer 9.
            let configured = ConfigureResponse::decode(reply.payload.as_slice()).unwrap();
            assert_eq!(configured.events, 0b10_0010_0000);

            for more in [true, false] {
                let state = SynchronizeRequest {
                    containers: vec![container("running")],
                    more,
                    ..Default::default()
                };
                let reply = rt.call(3, "Synchronize", state.encode_to_vec());
                let reply = SynchronizeResponse::decode(reply.payload.as_slice()).unwrap();
                assert_eq!(reply.more, more);
            }
            let start = StateChangeEvent {
                event: EVENT_START_CONTAINER,
                pod: None,
                container: Some(container("a")),
            };
            assert_eq!(
                rt.call(5, "StateChange", start.encode_to_vec()).status,
                None
            );
            // StopContainerRequest { pod = 1 { id: "p" }, container = 2 { id: "c" } }
            let stop = vec![0x0a, 3, 0x0a, 1, b'p', 0x12, 3, 0x0a, 1, b'c'];
            assert_eq!(rt.call(7, "StopContainer", stop).status, None);
            assert_eq!(
                rt.call(9, "CreateContainer", Vec::new())
                    .status
                    .unwrap()
                    .code,
                UNIMPLEMENTED
            );
        });
        let seen: Vec<_> = events
            .iter()
            .map(|e| (e.event, e.container.as_ref().unwrap().id.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (EVENT_SYNCHRONIZE, "running"),
                (EVENT_SYNCHRONIZE, "running"),
                (EVENT_START_CONTAINER, "a"),
                (EVENT_STOP_CONTAINER, "c")
            ]
        );
    }

    #[test]
    fn a_message_split_over_frames_is_reassembled() {
        let events = with_plugin(|mut rt| {
            rt.accept_registration();
            let request = TtrpcRequest {
                method: "Configure".to_string(),
                ..Default::default()
            }
            .encode_to_vec();
            let mut message = (request.len() as u32).to_be_bytes().to_vec();
            message.extend_from_slice(&[0, 0, 0, 1, TTRPC_REQUEST, 0]);
            message.extend_from_slice(&request);
            for part in [&message[..4], &message[4..12], &message[12..]] {
                rt.0.write_all(&PLUGIN_CONN.to_be_bytes()).unwrap();
                rt.0.write_all(&(part.len() as u32).to_be_bytes()).unwrap();
                rt.0.write_all(part).unwrap();
            }
            assert_eq!(rt.read().1, 1);
        });
        assert!(events.is_empty());
    }

    #[test]
    fn a_refused_registration_is_an_error() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let refusal = TtrpcResponse {
            status: Some(TtrpcStatus {
                code: 2,
                message: "bad index".to_string(),
            }),
            payload: Vec::new(),
        };
        let mut theirs = Runtime(theirs);
        write_message(
            &mut theirs.0,
            RUNTIME_CONN,
            1,
            TTRPC_RESPONSE,
            &refusal.encode_to_vec(),
        )
        .unwrap();
        let sysctl = SysctlClient::new("/nonexistent");
        let err = run_plugin(ours, "n", "x", &[1], sysctl, |_, _| {}).unwrap_err();
        assert!(err.to_string().contains("bad index"), "{err}");
    }

    #[test]
    fn configuration_sets_the_sysctl_socket_and_rejects_unknown_keys() {
        let configure = |config: &str| {
            let mut sysctl = SysctlClient::new("/default");
            let request = TtrpcRequest {
                method: "Configure".to_string(),
                payload: ConfigureRequest {
                    config: config.to_string(),
                }
                .encode_to_vec(),
                ..Default::default()
            };
            handle(&request, &[1], &mut sysctl, &|_, _| {}).map(|_| sysctl)
        };
        let sysctl = configure("sysctl_socket = \"/run/other.sock\"").unwrap();
        assert!(format!("{sysctl:?}").contains("/run/other.sock"));
        assert!(format!("{:?}", configure("").unwrap()).contains("/default"));
        assert_eq!(
            configure("persist_dir = \"/x\"").unwrap_err().code,
            INVALID_ARGUMENT
        );
    }

    #[test]
    fn a_snapshotter_that_does_not_answer_delays_an_event_by_less_than_nri_allows() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sysctl.sock");
        let _silent = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let annotated = pod(&[
            (PREFETCH_IMAGE_ANNOTATION, IMAGE),
            (NYDUS_PREFETCH_ANNOTATION, "/bin/app"),
        ]);
        let request = TtrpcRequest {
            method: "Synchronize".to_string(),
            payload: SynchronizeRequest {
                pods: vec![annotated; 5],
                ..Default::default()
            }
            .encode_to_vec(),
            ..Default::default()
        };
        let mut sysctl = SysctlClient::new(&socket);
        let started = std::time::Instant::now();
        handle(&request, &[1], &mut sysctl, &put_event_hints).unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(900));
        // containerd's default plugin request timeout is 2 s; it disconnects a slower plugin.
        assert!(started.elapsed() < std::time::Duration::from_millis(1900));
    }

    fn pod(annotations: &[(&str, &str)]) -> PodSandbox {
        PodSandbox {
            annotations: annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn pod_annotation_names_its_images_or_uses_the_image_annotation() {
        let hints = |annotations: &[(&str, &str)]| {
            event_hints(&StateChangeEvent {
                event: EVENT_RUN_POD_SANDBOX,
                pod: Some(pod(annotations)),
                container: None,
            })
        };
        let two = hints(&[(
            NYDUS_PREFETCH_ANNOTATION,
            r#"[{"image": "registry.local/app:1", "prefetch": "/bin/app\n/etc/app"},
                {"image": "registry.local/db:1", "prefetch": "/bin/db"}]"#,
        )])
        .unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].image, IMAGE);
        assert_eq!(two[0].files, ["/bin/app", "/etc/app"]);
        assert_eq!(two[1].files, ["/bin/db"]);

        let one = hints(&[
            (PREFETCH_IMAGE_ANNOTATION, IMAGE),
            (NYDUS_PREFETCH_ANNOTATION, "/bin/app\n"),
        ])
        .unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].files, ["/bin/app"]);

        assert!(hints(&[]).unwrap().is_empty());
        // A file list without an image cannot be attributed.
        assert!(hints(&[(NYDUS_PREFETCH_ANNOTATION, "/bin/app")]).is_err());
    }

    /// containerd hands a container the annotations of its pod.
    #[test]
    fn a_pod_annotation_on_a_container_is_not_read_as_files_of_its_image() {
        for (annotations, image) in [
            (
                vec![(
                    NYDUS_PREFETCH_ANNOTATION,
                    r#"[{"image": "registry.local/db:1", "prefetch": "/bin/db"}]"#,
                )],
                "registry.local/db:1",
            ),
            (
                vec![
                    (PREFETCH_IMAGE_ANNOTATION, "registry.local/db:1"),
                    (NYDUS_PREFETCH_ANNOTATION, "/bin/db"),
                ],
                "registry.local/db:1",
            ),
            (vec![(NYDUS_PREFETCH_ANNOTATION, "/bin/db")], IMAGE),
        ] {
            let event = StateChangeEvent {
                event: EVENT_START_CONTAINER,
                pod: None,
                container: Some(Container {
                    labels: HashMap::from([(CRI_IMAGE_NAME_LABEL.to_string(), IMAGE.to_string())]),
                    annotations: pod(&annotations).annotations,
                    ..Default::default()
                }),
            };
            let hints = event_hints(&event).unwrap();
            assert_eq!(hints.len(), 1);
            assert_eq!(hints[0].image, image);
            assert_eq!(hints[0].files, ["/bin/db"]);
        }
    }

    #[test]
    fn container_image_ref_uses_cri_image_label() {
        let container = Container {
            labels: HashMap::from([(CRI_IMAGE_NAME_LABEL.to_string(), IMAGE.to_string())]),
            ..Default::default()
        };
        assert_eq!(container_image_ref(&container).unwrap(), IMAGE);
        assert_eq!(container_image_ref(&Container::default()), None);
    }
}
