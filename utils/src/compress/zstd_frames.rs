// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Random access into zstd streams at frame boundaries.
//!
//! A zstd decoder can only start at a frame boundary: inside a frame it needs the whole history
//! window (up to 8 MiB for typical image layers) and entropy state, which libzstd cannot save.
//! Frames, however, are independent, and concatenated frames decode as one stream. So the
//! random-access unit is "decode from a frame start until the requested output is covered".
//!
//! The types mirror [`super::zlib_random`]: [`ZstdFrameReader`] decodes a layer while recording
//! where the current frame started, and [`ZstdFrameGenerator`] turns chunk boundaries into
//! [`ZranContext`] records whose dictionary is empty. Multi-frame layers (zstd:chunked, the
//! seekable format) get small contexts; a single-frame layer gets one context spanning the
//! layer, which [`ZstdStreamCursor`] serves by decoding forward, and a [`ZstdCursorPool`] keeps
//! several such cursors per blob so readers at different offsets do not restart each other.

use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::Instant;

use sha2::{Digest, Sha256};
use zstd::zstd_safe::{DCtx, DParameter, InBuffer, OutBuffer, get_error_name};

use super::zlib_random::{ZRAN_MAX_CI_ENTRIES, ZranChunkInfo, ZranContext};

const INPUT_BUF_SIZE: usize = 64 * 1024;

/// Largest window accepted, as `log2`: libzstd's default limit for streaming decoders.
const WINDOW_LOG_MAX: u32 = 27;

static CURSOR_RESTARTS: AtomicU64 = AtomicU64::new(0);
static CURSOR_SKIPPED_BYTES: AtomicU64 = AtomicU64::new(0);

/// [`ZstdStreamCursor`] totals of this process: reads behind the cursor's position in its own
/// context, which decode that context again from its start, and decompressed bytes decoded only
/// to reach a read's offset.
pub fn stream_cursor_counters() -> (u64, u64) {
    (
        CURSOR_RESTARTS.load(Ordering::Relaxed),
        CURSOR_SKIPPED_BYTES.load(Ordering::Relaxed),
    )
}

/// Bytes held by the cursors of this process.
static CURSOR_BYTES: AtomicUsize = AtomicUsize::new(0);
/// How many cursors one blob may have, and the optional cap on all cursors' memory.
static CURSOR_LIMITS: OnceLock<CursorLimits> = OnceLock::new();
/// Every live pool, so a pool short of budget can free another pool's least recently used one,
/// and memory pressure can release idle cursors.
static POOLS: Mutex<Vec<Weak<PoolInner>>> = Mutex::new(Vec::new());
/// The memory pressure the process's pools follow.
static PRESSURE: MemoryPressure = MemoryPressure::new();
static PRESSURE_RELEASES: AtomicU64 = AtomicU64::new(0);
static PRESSURE_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Limits on the [`ZstdCursorPool`]s of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorLimits {
    /// Most bytes the cursors of all blobs may hold before a pool stops adding cursors beyond its
    /// first; `None` for no byte cap. Without a [`MemoryPressure`] monitor, a pool adds cursors
    /// beyond its first only within this cap.
    pub budget: Option<u64>,
    /// Most cursors one blob may have: the reads of one image that can be in flight at once,
    /// which is its daemon's worker threads. More could not all be in use together.
    pub per_blob: usize,
}

impl CursorLimits {
    /// `per_blob` cursors per blob (at least one) and no byte cap.
    pub fn new(per_blob: usize) -> Self {
        Self {
            budget: None,
            per_blob: per_blob.max(1),
        }
    }

    /// Without configuration: one cursor per CPU per blob, since no more reads than that decode
    /// at once.
    fn unconfigured() -> Self {
        Self::new(std::thread::available_parallelism().map_or(1, |n| n.get()))
    }
}

/// Set the process's cursor limits; only the first call has an effect, and it must come before
/// the first read. Returns whether it took effect.
pub fn set_cursor_limits(limits: CursorLimits) -> bool {
    CURSOR_LIMITS.set(limits).is_ok()
}

fn cursor_limits() -> CursorLimits {
    *CURSOR_LIMITS.get_or_init(CursorLimits::unconfigured)
}

/// The bytes the process's cursors hold.
pub fn cursor_memory() -> u64 {
    CURSOR_BYTES.load(Ordering::Relaxed) as u64
}

/// Process totals of the pools' response to memory pressure: cursors released when it was
/// signalled, and cursors beyond a blob's first refused while it lasted.
pub fn pressure_counters() -> (u64, u64) {
    (
        PRESSURE_RELEASES.load(Ordering::Relaxed),
        PRESSURE_REFUSALS.load(Ordering::Relaxed),
    )
}

/// Memory pressure as a monitor reports it, for example systemd's memory pressure protocol or a
/// PSI trigger on the process's cgroup. A pool adds cursors beyond a blob's first only while no
/// event has arrived within the last trigger window, and an event releases every idle cursor
/// beyond a blob's first.
pub struct MemoryPressure {
    /// The monitor's trigger window in milliseconds; 0 while no monitor runs.
    window_ms: AtomicU64,
    /// When the last event arrived, in milliseconds after [`Self::epoch`] plus one; 0 for none.
    last_event: AtomicU64,
}

impl MemoryPressure {
    const fn new() -> Self {
        Self {
            window_ms: AtomicU64::new(0),
            last_event: AtomicU64::new(0),
        }
    }

    fn epoch() -> Instant {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        *EPOCH.get_or_init(Instant::now)
    }

    fn now_ms() -> u64 {
        Self::epoch().elapsed().as_millis() as u64 + 1
    }

    /// Whether pressure is low: `None` without a monitor, otherwise whether no event arrived
    /// within the last window. The kernel signals a PSI trigger at most once per window while the
    /// stall stays above its threshold, so an event that recent means the pressure lasts.
    fn is_low(&self) -> Option<bool> {
        let window = self.window_ms.load(Ordering::Relaxed);
        if window == 0 {
            return None;
        }
        let last = self.last_event.load(Ordering::Relaxed);
        Some(last == 0 || Self::now_ms().saturating_sub(last) > window)
    }

    /// Record that a monitor runs with trigger `window`.
    fn start(&self, window: std::time::Duration) {
        self.window_ms
            .store((window.as_millis() as u64).max(1), Ordering::Relaxed);
    }

    /// Record an event and release the idle cursors beyond each blob's first; returns how many.
    fn signal(&'static self) -> usize {
        self.last_event.store(Self::now_ms(), Ordering::Relaxed);
        let pools: Vec<Arc<PoolInner>> = POOLS
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|p| std::ptr::eq(p.pressure, self))
            .collect();
        let mut released = 0;
        for pool in &pools {
            let mut state = pool.state.lock().unwrap();
            // A blob keeps one cursor: one in use, or else its most recently used free one.
            let keep = usize::from(state.checked_out == 0);
            state.free.sort_by_key(|f| std::cmp::Reverse(f.1));
            let keep = keep.min(state.free.len());
            let idle = state.free.split_off(keep);
            drop(state);
            released += idle.len();
        }
        PRESSURE_RELEASES.fetch_add(released as u64, Ordering::Relaxed);
        released
    }
}

/// Start following memory pressure from a monitor whose trigger window is `window`. Call
/// [`memory_pressure_event`] for each of its events.
pub fn start_memory_pressure(window: std::time::Duration) {
    PRESSURE.start(window);
}

/// Stop following memory pressure, when its monitor can no longer report it: pools then add
/// cursors beyond a blob's first only within the byte cap.
pub fn stop_memory_pressure() {
    PRESSURE.window_ms.store(0, Ordering::Relaxed);
}

/// A memory pressure event: idle cursors beyond each blob's first are released, and no more are
/// added until the pressure has been low for a trigger window. Returns how many were released.
pub fn memory_pressure_event() -> usize {
    PRESSURE.signal()
}

/// A cursor's share of [`CURSOR_BYTES`], returned when dropped.
struct Charge(usize);

impl Charge {
    /// Charge `bytes` whatever the budget.
    fn force(bytes: usize) -> Self {
        CURSOR_BYTES.fetch_add(bytes, Ordering::Relaxed);
        Charge(bytes)
    }

    /// Charge `bytes` if `budget` has room for them.
    fn within_budget(bytes: usize, budget: usize) -> Option<Self> {
        CURSOR_BYTES
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&total| total <= budget)
            })
            .ok()
            .map(|_| Charge(bytes))
    }

    fn set(&mut self, bytes: usize) {
        CURSOR_BYTES.fetch_add(bytes, Ordering::Relaxed);
        CURSOR_BYTES.fetch_sub(self.0, Ordering::Relaxed);
        self.0 = bytes;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        CURSOR_BYTES.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Whether `buf` starts with a zstd frame or a zstd skippable frame.
pub fn is_zstd_magic(buf: &[u8]) -> bool {
    match buf {
        [0x28, 0xb5, 0x2f, 0xfd, ..] => true,
        [b0, 0x2a, 0x4d, 0x18, ..] => b0 & 0xf0 == 0x50,
        _ => false,
    }
}

fn new_dctx() -> io::Result<DCtx<'static>> {
    let mut dctx = DCtx::create();
    dctx.set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))
        .map_err(zstd_error)?;
    Ok(dctx)
}

fn zstd_error(code: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, get_error_name(code))
}

/// One decode step: feed `input`, fill `output`. Returns `(consumed, produced, frame_done)`.
fn decode_step(
    dctx: &mut DCtx<'static>,
    input: &[u8],
    output: &mut [u8],
) -> io::Result<(usize, usize, bool)> {
    let mut inb = InBuffer::around(input);
    let mut outb = OutBuffer::around(output);
    let hint = dctx
        .decompress_stream(&mut outb, &mut inb)
        .map_err(zstd_error)?;
    Ok((inb.pos(), outb.pos(), hint == 0))
}

struct ReaderState<R> {
    reader: R,
    dctx: DCtx<'static>,
    input: Vec<u8>,
    in_start: usize,
    in_end: usize,
    reader_hash: Sha256,
    reader_size: u64,
    eof: bool,
    /// Compressed bytes consumed by the decoder.
    in_pos: u64,
    /// Decompressed bytes produced.
    out_pos: u64,
    /// `(in_pos, out_pos)` where the frame being decoded started, while one is in progress.
    frame: Option<(u64, u64)>,
    /// Compressed end offset of every completed frame, by frame number.
    frame_ends: Vec<u64>,
}

impl<R: Read> ReaderState<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.in_start == self.in_end && !self.eof {
                let n = self.reader.read(&mut self.input)?;
                self.reader_hash.update(&self.input[..n]);
                self.reader_size += n as u64;
                (self.in_start, self.in_end, self.eof) = (0, n, n == 0);
            }
            let exhausted = self.in_start == self.in_end;
            if exhausted && self.frame.is_none() {
                return Ok(0);
            }
            self.frame.get_or_insert((self.in_pos, self.out_pos));
            // With the input exhausted the decoder may still hold decoded bytes to flush.
            let (consumed, produced, frame_done) =
                decode_step(&mut self.dctx, &self.input[self.in_start..self.in_end], buf)?;
            if exhausted && produced == 0 && !frame_done {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zstd stream ends inside a frame",
                ));
            }
            self.in_start += consumed;
            self.in_pos += consumed as u64;
            self.out_pos += produced as u64;
            if frame_done {
                self.frame = None;
                self.frame_ends.push(self.in_pos);
            }
            // Skippable frames and header bytes produce nothing; keep decoding.
            if produced > 0 {
                return Ok(produced);
            }
        }
    }
}

/// A zstd decoding reader for OCI layer tarballs that tracks frame boundaries. Clones share
/// the same decoder.
pub struct ZstdFrameReader<R> {
    inner: Arc<Mutex<ReaderState<R>>>,
}

impl<R> Clone for ZstdFrameReader<R> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<R> ZstdFrameReader<R> {
    /// Create a reader decoding `reader`, whose first bytes are `initial` (already read by a
    /// format sniffer).
    pub fn new(reader: R, initial: &[u8]) -> io::Result<Self> {
        let mut input = vec![0u8; INPUT_BUF_SIZE.max(initial.len())];
        input[..initial.len()].copy_from_slice(initial);
        let mut reader_hash = Sha256::new();
        reader_hash.update(initial);
        let state = ReaderState {
            reader,
            dctx: new_dctx()?,
            input,
            in_start: 0,
            in_end: initial.len(),
            reader_hash,
            reader_size: initial.len() as u64,
            eof: false,
            in_pos: 0,
            out_pos: 0,
            frame: None,
            frame_ends: Vec::new(),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(state)),
        })
    }

    /// Size of the compressed data read so far.
    pub fn get_data_size(&self) -> u64 {
        self.inner.lock().unwrap().reader_size
    }

    /// SHA-256 of the compressed data read so far.
    pub fn get_data_digest(&self) -> Sha256 {
        self.inner.lock().unwrap().reader_hash.clone()
    }

    /// `(in_pos, out_pos)`: compressed bytes consumed and decompressed bytes produced.
    fn position(&self) -> (u64, u64) {
        let state = self.inner.lock().unwrap();
        (state.in_pos, state.out_pos)
    }

    /// Start of the frame the next decompressed byte belongs to, as `(in_pos, out_pos)`.
    fn frame_start(&self) -> (u64, u64) {
        let state = self.inner.lock().unwrap();
        state.frame.unwrap_or((state.in_pos, state.out_pos))
    }

    /// Number of the frame holding the last decompressed byte produced.
    fn last_output_frame(&self) -> usize {
        let state = self.inner.lock().unwrap();
        match state.frame {
            Some(_) => state.frame_ends.len(),
            None => state.frame_ends.len().saturating_sub(1),
        }
    }

    /// Compressed end offset of frame `frame`, once it completed.
    fn frame_end(&self, frame: usize) -> Option<u64> {
        self.inner.lock().unwrap().frame_ends.get(frame).copied()
    }
}

impl<R: Read> Read for ZstdFrameReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.lock().unwrap().read(buf)
    }
}

/// Generates random-access contexts for a zstd stream: each context starts at a frame boundary
/// and extends to the end of the last chunk assigned to it.
pub struct ZstdFrameGenerator<R> {
    reader: ZstdFrameReader<R>,
    ci_array: Vec<ZranContext>,
    /// Per context, the frame holding the end of its last chunk. A context's compressed range
    /// ends with that frame: libzstd may report input as consumed only after it already
    /// returned the output it decodes to, so the consumed count at a chunk end can fall short.
    ci_last_frame: Vec<usize>,
    finished: bool,
    curr_ci_idx: Option<usize>,
    curr_out_offset: u64,
    curr_in_offset: u64,
}

impl<R: Read> ZstdFrameGenerator<R> {
    pub fn new(reader: ZstdFrameReader<R>) -> Self {
        Self {
            reader,
            ci_array: Vec::new(),
            ci_last_frame: Vec::new(),
            finished: false,
            curr_ci_idx: None,
            curr_out_offset: 0,
            curr_in_offset: 0,
        }
    }

    /// Begin a chunk at the current read position; returns its context index.
    pub fn begin_read(&mut self) -> io::Result<u32> {
        let (frame_in, frame_out) = self.reader.frame_start();
        let idx = match self.curr_ci_idx {
            Some(idx) if self.ci_array[idx].in_offset == frame_in => idx,
            _ => {
                if self.ci_array.len() >= ZRAN_MAX_CI_ENTRIES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "too many zstd context entries",
                    ));
                }
                self.ci_array.push(ZranContext {
                    in_offset: frame_in,
                    out_offset: frame_out,
                    in_len: 0,
                    out_len: 0,
                    ctx_byte: 0,
                    ctx_bits: 0,
                    dict: Vec::new(),
                });
                self.ci_last_frame.push(0);
                self.ci_array.len() - 1
            }
        };
        self.curr_ci_idx = Some(idx);
        (self.curr_in_offset, self.curr_out_offset) = self.reader.position();
        Ok(idx as u32)
    }

    /// Finish the chunk begun by [`Self::begin_read`] at the current read position.
    pub fn end_read(&mut self) -> io::Result<ZranChunkInfo> {
        let idx = self.curr_ci_idx.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid compression state")
        })?;
        let (in_pos, out_pos) = self.reader.position();
        let too_large = |_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd frame decodes to more than 4 GiB; random access needs smaller frames",
            )
        };
        let ctx = &mut self.ci_array[idx];
        let info = ZranChunkInfo {
            ci_index: idx as u32,
            ci_offset: u32::try_from(self.curr_out_offset - ctx.out_offset).map_err(too_large)?,
            ci_len: u32::try_from(out_pos - self.curr_out_offset).map_err(too_large)?,
            in_pos: self.curr_in_offset,
            in_len: u32::try_from(in_pos - self.curr_in_offset).map_err(too_large)?,
        };
        ctx.out_len = u32::try_from(out_pos - ctx.out_offset).map_err(too_large)?;
        self.ci_last_frame[idx] = self.reader.last_output_frame();
        Ok(info)
    }

    /// Read the stream to its end and fix every context's compressed size, so the reader's
    /// digest and size cover the whole input. Idempotent.
    pub fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        io::copy(&mut self.reader, &mut io::sink())?;
        for (ctx, &frame) in self.ci_array.iter_mut().zip(&self.ci_last_frame) {
            let end = self.reader.frame_end(frame).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "zstd frame never completed")
            })?;
            ctx.in_len = u32::try_from(end - ctx.in_offset).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zstd context spans more than 4 GiB of compressed data",
                )
            })?;
        }
        self.finished = true;
        Ok(())
    }

    /// The generated contexts; complete only after [`Self::finish`].
    pub fn get_compression_ctx_array(&self) -> &[ZranContext] {
        &self.ci_array
    }

    /// Reader decoding the stream for the tar parser.
    pub fn reader(&self) -> ZstdFrameReader<R> {
        self.reader.clone()
    }
}

/// Decode a whole context: `input` holds the context's compressed bytes (starting at a frame
/// start), and `output` is filled completely.
pub fn decompress_context(input: &[u8], output: &mut [u8]) -> io::Result<()> {
    let mut dctx = new_dctx()?;
    let (mut in_pos, mut out_pos) = (0, 0);
    while out_pos < output.len() {
        let (consumed, produced, _) =
            decode_step(&mut dctx, &input[in_pos..], &mut output[out_pos..])?;
        // No progress with the input exhausted: nothing is left to flush either.
        if consumed == 0 && produced == 0 && in_pos == input.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "zstd context ends before its decoded size",
            ));
        }
        in_pos += consumed;
        out_pos += produced;
    }
    Ok(())
}

/// A forward-only decoding position inside one zstd context, for contexts too large to decode
/// in memory at once. Reads at or after the position continue from it; earlier reads restart
/// at the context start.
pub struct ZstdStreamCursor {
    ctx_in_offset: u64,
    ctx_in_end: u64,
    dctx: DCtx<'static>,
    /// Absolute compressed position of the next byte to read from the backend.
    in_pos: u64,
    /// Decompressed position, relative to the context start.
    out_pos: u64,
    input: Vec<u8>,
    in_start: usize,
    in_end: usize,
    /// This cursor's share of the process's cursor memory, measured after its first decode step,
    /// when libzstd has allocated the window the frame header asks for.
    charge: Charge,
    measured: bool,
    /// Where the measured size is published, for the pool's budget checks.
    size: Arc<AtomicUsize>,
}

impl ZstdStreamCursor {
    const READ_SIZE: usize = 1024 * 1024;

    fn new(ctx: &ZranContext, charge: Charge, size: Arc<AtomicUsize>) -> io::Result<Self> {
        // The context comes from blob metadata, which is not validated before it gets here.
        let ctx_in_end = ctx
            .in_offset
            .checked_add(ctx.in_len as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zstd context range overflows the blob offset space",
                )
            })?;
        Ok(Self {
            ctx_in_offset: ctx.in_offset,
            ctx_in_end,
            dctx: new_dctx()?,
            in_pos: ctx.in_offset,
            out_pos: 0,
            input: vec![0u8; Self::READ_SIZE],
            in_start: 0,
            in_end: 0,
            charge,
            measured: false,
            size,
        })
    }

    /// Fill `output` with the context's decompressed bytes at `offset` (relative to the context
    /// start), reading compressed bytes with `read_at(buf, blob_offset)`.
    pub fn read(
        cursor: &mut Option<Self>,
        ctx: &ZranContext,
        offset: u64,
        output: &mut [u8],
        mut read_at: impl FnMut(&mut [u8], u64) -> io::Result<usize>,
    ) -> io::Result<()> {
        let reusable = cursor
            .as_ref()
            .is_some_and(|c| c.ctx_in_offset == ctx.in_offset && c.out_pos <= offset);
        if !reusable {
            if Self::is_restart(cursor.as_ref(), ctx, offset) {
                CURSOR_RESTARTS.fetch_add(1, Ordering::Relaxed);
            }
            *cursor = Some(Self::new(ctx, Charge::force(0), Arc::default())?);
        }
        let this = cursor.as_mut().unwrap();
        let result = this.read_forward(offset, output, &mut read_at);
        if result.is_err() {
            // The decoder state is unknown after a failure.
            *cursor = None;
        }
        result
    }

    /// Whether reading `ctx` at `offset` decodes `cursor`'s context again from its start: a read
    /// behind its position. Moving on to another context is not one.
    fn is_restart(cursor: Option<&Self>, ctx: &ZranContext, offset: u64) -> bool {
        cursor.is_some_and(|c| c.ctx_in_offset == ctx.in_offset && c.out_pos > offset)
    }

    fn read_forward(
        &mut self,
        offset: u64,
        output: &mut [u8],
        read_at: &mut impl FnMut(&mut [u8], u64) -> io::Result<usize>,
    ) -> io::Result<()> {
        if self.out_pos < offset {
            // Allocated per skip rather than held, so an idle cursor does not keep it.
            let mut scratch = vec![0u8; ((offset - self.out_pos) as usize).min(Self::READ_SIZE)];
            while self.out_pos < offset {
                let want = ((offset - self.out_pos) as usize).min(scratch.len());
                self.decode_into(&mut scratch[..want], read_at)?;
                CURSOR_SKIPPED_BYTES.fetch_add(want as u64, Ordering::Relaxed);
            }
        }
        self.decode_into(output, read_at)
    }

    /// Decode exactly `output.len()` bytes at the current position.
    fn decode_into(
        &mut self,
        output: &mut [u8],
        read_at: &mut impl FnMut(&mut [u8], u64) -> io::Result<usize>,
    ) -> io::Result<()> {
        let mut filled = 0;
        while filled < output.len() {
            let want = ((self.ctx_in_end - self.in_pos) as usize).min(self.input.len());
            if self.in_start == self.in_end && want > 0 {
                let n = read_at(&mut self.input[..want], self.in_pos)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "backend returned no data inside a zstd context",
                    ));
                }
                (self.in_start, self.in_end) = (0, n);
                self.in_pos += n as u64;
            }
            let (consumed, produced, _) = decode_step(
                &mut self.dctx,
                &self.input[self.in_start..self.in_end],
                &mut output[filled..],
            )?;
            // No progress with the context exhausted: nothing is left to flush either.
            if consumed == 0 && produced == 0 && self.in_start == self.in_end {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zstd context ends before the requested data",
                ));
            }
            self.in_start += consumed;
            filled += produced;
            self.out_pos += produced as u64;
            if !self.measured {
                self.measured = true;
                let bytes = self.dctx.sizeof() + self.input.capacity();
                self.charge.set(bytes);
                self.size.store(bytes, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

/// The [`ZstdStreamCursor`]s of one blob. A read continues the free cursor nearest below its
/// offset; without one it starts a new cursor while the blob has fewer than
/// [`CursorLimits::per_blob`], memory pressure is low (see [`MemoryPressure`]) and the optional
/// byte cap allows, and otherwise restarts the pool's least recently used one. A blob's first cursor is created
/// whatever the budget, so a pool never holds less than the single cursor it replaces. Each
/// cursor has one reader at a time; readers of different offsets decode in parallel.
pub struct ZstdCursorPool(Arc<PoolInner>);

struct PoolInner {
    state: Mutex<PoolState>,
    returned: Condvar,
    /// Memory of one cursor of this blob, once one has been measured; 0 before.
    cursor_size: Arc<AtomicUsize>,
    /// Limits of its own instead of the process's, for tests.
    limits: Option<CursorLimits>,
    /// The memory pressure it follows: the process's, or a test's own.
    pressure: &'static MemoryPressure,
    /// Listed in [`POOLS`]: frees other listed pools' cursors and may lose its own to them.
    registered: bool,
}

#[derive(Default)]
struct PoolState {
    free: Vec<(ZstdStreamCursor, Instant)>,
    checked_out: usize,
}

impl PoolState {
    fn len(&self) -> usize {
        self.free.len() + self.checked_out
    }

    fn least_recently_used(&self) -> Option<usize> {
        (0..self.free.len()).min_by_key(|&i| self.free[i].1)
    }
}

impl Default for ZstdCursorPool {
    fn default() -> Self {
        Self::new(None, true)
    }
}

/// A checked-out cursor, returned to its pool when dropped; dropped instead if `keep` is unset.
struct Lease<'a> {
    pool: &'a PoolInner,
    cursor: Option<ZstdStreamCursor>,
    keep: bool,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock().unwrap();
        state.checked_out -= 1;
        if let Some(cursor) = self.cursor.take().filter(|_| self.keep) {
            state.free.push((cursor, Instant::now()));
        }
        drop(state);
        self.pool.returned.notify_all();
    }
}

impl ZstdCursorPool {
    /// Fill `output` with the decompressed bytes of `ctx` at `offset` (relative to the context
    /// start), reading compressed bytes with `read_at(buf, blob_offset)`.
    pub fn read(
        &self,
        ctx: &ZranContext,
        offset: u64,
        output: &mut [u8],
        mut read_at: impl FnMut(&mut [u8], u64) -> io::Result<usize>,
    ) -> io::Result<()> {
        let mut lease = self.checkout(ctx, offset)?;
        let cursor = lease.cursor.as_mut().unwrap();
        let result = cursor.read_forward(offset, output, &mut read_at);
        // The decoder state is unknown after a failure.
        lease.keep = result.is_ok();
        result
    }

    /// A pool; `registered` lets pools short of budget free its cursors.
    fn new(limits: Option<CursorLimits>, registered: bool) -> Self {
        Self::following(limits, registered, &PRESSURE)
    }

    fn following(
        limits: Option<CursorLimits>,
        registered: bool,
        pressure: &'static MemoryPressure,
    ) -> Self {
        let inner = Arc::new(PoolInner {
            state: Default::default(),
            returned: Condvar::new(),
            cursor_size: Default::default(),
            limits,
            pressure,
            registered,
        });
        if registered {
            let mut pools = POOLS.lock().unwrap();
            pools.retain(|p| p.strong_count() > 0);
            pools.push(Arc::downgrade(&inner));
        }
        Self(inner)
    }

    fn checkout(&self, ctx: &ZranContext, offset: u64) -> io::Result<Lease<'_>> {
        let inner = &*self.0;
        let mut freed_elsewhere = false;
        let mut state = inner.state.lock().unwrap();
        loop {
            let nearest = (0..state.free.len())
                .filter(|&i| {
                    let c = &state.free[i].0;
                    c.ctx_in_offset == ctx.in_offset && c.out_pos <= offset
                })
                .max_by_key(|&i| state.free[i].0.out_pos);
            if let Some(i) = nearest {
                let (cursor, _) = state.free.swap_remove(i);
                return Ok(self.lease(state, Some(cursor)));
            }
            let size = inner.cursor_size.load(Ordering::Relaxed);
            let limits = inner.limits.unwrap_or_else(cursor_limits);
            let room = state.len() < limits.per_blob;
            let mut capped = false;
            let charge = if state.len() == 0 {
                Some(Charge::force(0))
            } else if room && size > 0 {
                // Unmeasured (0): the first cursor has not decoded yet, so wait for it.
                match (inner.pressure.is_low(), limits.budget) {
                    (Some(false), _) => {
                        PRESSURE_REFUSALS.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                    (Some(true), None) => Some(Charge::force(size)),
                    (_, Some(budget)) => {
                        capped = true;
                        Charge::within_budget(size, usize::try_from(budget).unwrap_or(usize::MAX))
                    }
                    // Neither pressure nor a cap tells whether the memory can be spared.
                    (None, None) => None,
                }
            } else {
                None
            };
            if let Some(charge) = charge {
                return self.start(state, ctx, charge);
            }
            if capped && !freed_elsewhere && inner.registered {
                freed_elsewhere = true;
                drop(state);
                let freed = free_one_elsewhere(inner);
                state = inner.state.lock().unwrap();
                if freed {
                    continue;
                }
            }
            if let Some(i) = state.least_recently_used() {
                let (old, _) = state.free.swap_remove(i);
                if ZstdStreamCursor::is_restart(Some(&old), ctx, offset) {
                    CURSOR_RESTARTS.fetch_add(1, Ordering::Relaxed);
                }
                drop(old);
                return self.start(state, ctx, Charge::force(size));
            }
            state = inner.returned.wait(state).unwrap();
            freed_elsewhere = false;
        }
    }

    fn lease<'a>(
        &'a self,
        mut state: std::sync::MutexGuard<'_, PoolState>,
        cursor: Option<ZstdStreamCursor>,
    ) -> Lease<'a> {
        state.checked_out += 1;
        Lease {
            pool: &self.0,
            cursor,
            keep: false,
        }
    }

    /// Check out a new cursor at the context start, built outside the pool's lock.
    fn start(
        &self,
        state: std::sync::MutexGuard<'_, PoolState>,
        ctx: &ZranContext,
        charge: Charge,
    ) -> io::Result<Lease<'_>> {
        let mut lease = self.lease(state, None);
        lease.cursor = Some(ZstdStreamCursor::new(
            ctx,
            charge,
            self.0.cursor_size.clone(),
        )?);
        Ok(lease)
    }
}

/// Drop the least recently used free cursor of another pool holding more than one cursor.
fn free_one_elsewhere(own: &PoolInner) -> bool {
    let pools: Vec<Arc<PoolInner>> = POOLS
        .lock()
        .unwrap()
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|p| !std::ptr::eq(&**p, own) && std::ptr::eq(p.pressure, own.pressure))
        .collect();
    let mut oldest: Option<(Instant, &Arc<PoolInner>)> = None;
    for pool in &pools {
        let state = pool.state.lock().unwrap();
        if state.len() > 1
            && let Some(i) = state.least_recently_used()
            && oldest.is_none_or(|(t, _)| state.free[i].1 < t)
        {
            oldest = Some((state.free[i].1, pool));
        }
    }
    let Some((_, pool)) = oldest else {
        return false;
    };
    let mut state = pool.state.lock().unwrap();
    // The pool may have changed since it was looked at.
    let victim = match state.least_recently_used() {
        Some(i) if state.len() > 1 => state.free.swap_remove(i),
        _ => return false,
    };
    drop(state);
    drop(victim);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(data: &[u8]) -> Vec<u8> {
        zstd::encode_all(data, 3).unwrap()
    }

    fn skippable(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x50, 0x2a, 0x4d, 0x18];
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Reads `chunks` (sizes) through a generator, returning the chunk infos and contexts.
    fn chunk_stream(stream: &[u8], chunks: &[usize]) -> (Vec<ZranChunkInfo>, Vec<ZranContext>) {
        let mut reader = ZstdFrameReader::new(Cursor::new(stream.to_vec()), &[]).unwrap();
        let mut generator = ZstdFrameGenerator::new(reader.clone());
        let mut infos = Vec::new();
        for &size in chunks {
            generator.begin_read().unwrap();
            let mut buf = vec![0u8; size];
            reader.read_exact(&mut buf).unwrap();
            infos.push(generator.end_read().unwrap());
        }
        generator.finish().unwrap();
        let contexts = generator
            .get_compression_ctx_array()
            .iter()
            .map(|c| ZranContext {
                in_offset: c.in_offset,
                out_offset: c.out_offset,
                in_len: c.in_len,
                out_len: c.out_len,
                ctx_byte: 0,
                ctx_bits: 0,
                dict: Vec::new(),
            })
            .collect();
        (infos, contexts)
    }

    /// Decode chunk `info` from `stream` through its context.
    fn decode_chunk(stream: &[u8], ctx: &ZranContext, info: &ZranChunkInfo) -> Vec<u8> {
        let input = &stream[ctx.in_offset as usize..(ctx.in_offset + ctx.in_len as u64) as usize];
        let mut out = vec![0u8; ctx.out_len as usize];
        decompress_context(input, &mut out).unwrap();
        out[info.ci_offset as usize..(info.ci_offset + info.ci_len) as usize].to_vec()
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn detects_frame_and_skippable_magics() {
        assert!(is_zstd_magic(&frame(b"x")));
        assert!(is_zstd_magic(&skippable(b"meta")));
        assert!(is_zstd_magic(&[0x5f, 0x2a, 0x4d, 0x18]));
        assert!(!is_zstd_magic(&[0x1f, 0x8b, 0x08, 0x00]));
        assert!(!is_zstd_magic(b"ustar"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn contexts_start_at_frame_boundaries_and_extend_within_a_frame() {
        let (a, b, c) = (pattern(3000, 1), pattern(5000, 2), pattern(2000, 3));
        let (fa, fb) = (frame(&a), frame(&b));
        let mut stream = fa.clone();
        stream.extend_from_slice(&skippable(b"toc"));
        stream.extend_from_slice(&fb);
        stream.extend_from_slice(&frame(&c));
        let plain = [a, b, c].concat();

        // Two chunks inside frame a, one spanning a→b, one inside b, one spanning b→c.
        let (infos, contexts) = chunk_stream(&stream, &[1000, 1000, 2000, 3000, 3000]);
        let indexes: Vec<u32> = infos.iter().map(|i| i.ci_index).collect();
        assert_eq!(indexes, vec![0, 0, 0, 1, 1]);
        assert_eq!(contexts[0].in_offset, 0);
        // Frame b's context starts after the skippable frame.
        assert_eq!(
            contexts[1].in_offset,
            (fa.len() + skippable(b"toc").len()) as u64
        );
        assert_eq!(contexts[1].out_offset, 3000);

        let mut pos = 0;
        for info in &infos {
            let got = decode_chunk(&stream, &contexts[info.ci_index as usize], info);
            assert_eq!(got, plain[pos..pos + info.ci_len as usize]);
            pos += info.ci_len as usize;
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn reader_digest_and_size_cover_the_consumed_input() {
        let stream = frame(&pattern(10_000, 7));
        let mut reader =
            ZstdFrameReader::new(Cursor::new(stream[4..].to_vec()), &stream[..4]).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, pattern(10_000, 7));
        assert_eq!(reader.get_data_size(), stream.len() as u64);
        assert_eq!(
            reader.get_data_digest().finalize().as_slice(),
            Sha256::digest(&stream).as_slice()
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn truncated_frames_fail() {
        let stream = frame(&pattern(100_000, 9));
        let mut reader =
            ZstdFrameReader::new(Cursor::new(stream[..stream.len() - 8].to_vec()), &[]).unwrap();
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "zstd is C code; the 3 MiB input alone takes minutes")]
    fn stream_cursor_reads_forward_and_restarts_behind_its_position() {
        let plain = pattern(3 * 1024 * 1024, 5);
        let stream = frame(&plain);
        let ctx = ZranContext {
            in_offset: 0,
            out_offset: 0,
            in_len: stream.len() as u32,
            out_len: plain.len() as u32,
            ctx_byte: 0,
            ctx_bits: 0,
            dict: Vec::new(),
        };
        let reads = std::cell::Cell::new(0u64);
        let read_at = |buf: &mut [u8], off: u64| {
            reads.set(reads.get() + buf.len() as u64);
            let off = off as usize;
            let n = buf.len().min(stream.len() - off);
            buf[..n].copy_from_slice(&stream[off..off + n]);
            io::Result::Ok(n)
        };

        let (restarts, skipped) = stream_cursor_counters();
        let mut cursor = None;
        let mut buf = vec![0u8; 4096];
        for offset in [2 * 1024 * 1024, 2 * 1024 * 1024 + 4096, 100, 2_500_000] {
            ZstdStreamCursor::read(&mut cursor, &ctx, offset, &mut buf, read_at).unwrap();
            assert_eq!(buf, plain[offset as usize..offset as usize + 4096]);
        }
        // Forward reads reuse the decoder: the first two reads fetch the input once, the
        // backward read restarts at the context start.
        assert!(reads.get() < 3 * stream.len() as u64);
        // Other tests decode concurrently, so the totals grow at least by this test's share:
        // one restart, and the bytes decoded only to reach 2 MiB, 100 and 2_500_000.
        let (restarts_now, skipped_now) = stream_cursor_counters();
        assert!(restarts_now > restarts);
        assert!(skipped_now - skipped >= 2 * 1024 * 1024 + 100 + (2_500_000 - 4196));

        let mut past_end = vec![0u8; 4096];
        let end = plain.len() as u64 - 100;
        assert!(ZstdStreamCursor::read(&mut cursor, &ctx, end, &mut past_end, read_at).is_err());
        assert!(cursor.is_none(), "a failed read drops the decoder state");
    }

    /// A single-frame stream of `len` bytes and its context. The frame compresses to well under
    /// one cursor read, so each decoder start reads the backend exactly once.
    fn single_frame(len: usize) -> (Vec<u8>, Vec<u8>, ZranContext) {
        let plain = pattern(len, 11);
        let stream = frame(&plain);
        let ctx = ZranContext {
            in_offset: 0,
            out_offset: 0,
            in_len: stream.len() as u32,
            out_len: plain.len() as u32,
            ctx_byte: 0,
            ctx_bits: 0,
            dict: Vec::new(),
        };
        assert!(stream.len() < ZstdStreamCursor::READ_SIZE);
        (plain, stream, ctx)
    }

    struct Source {
        stream: Vec<u8>,
        ctx: ZranContext,
        reads: AtomicUsize,
    }

    impl Source {
        fn new(stream: Vec<u8>, ctx: ZranContext) -> Self {
            Self {
                stream,
                ctx,
                reads: AtomicUsize::new(0),
            }
        }

        fn read(&self, pool: &ZstdCursorPool, offset: usize, len: usize) -> io::Result<Vec<u8>> {
            let mut out = vec![0u8; len];
            pool.read(&self.ctx, offset as u64, &mut out, |buf, off| {
                self.reads.fetch_add(1, Ordering::Relaxed);
                let off = off as usize;
                let n = buf.len().min(self.stream.len() - off);
                buf[..n].copy_from_slice(&self.stream[off..off + n]);
                Ok(n)
            })?;
            Ok(out)
        }

        fn starts(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }
    }

    fn positions(pool: &ZstdCursorPool) -> Vec<u64> {
        let mut out: Vec<u64> = pool
            .0
            .state
            .lock()
            .unwrap()
            .free
            .iter()
            .map(|c| c.0.out_pos)
            .collect();
        out.sort();
        out
    }

    const MIB: usize = 1024 * 1024;

    /// Limits with `bytes` of budget and no cap on cursors per blob.
    fn budget(bytes: u64) -> Option<CursorLimits> {
        Some(CursorLimits {
            budget: Some(bytes),
            per_blob: usize::MAX,
        })
    }

    /// Memory pressure of a test's own, with a monitor whose window is `window_ms` (0: none).
    fn pressure(window_ms: u64) -> &'static MemoryPressure {
        let pressure = Box::leak(Box::new(MemoryPressure::new()));
        if window_ms > 0 {
            pressure.start(std::time::Duration::from_millis(window_ms));
        }
        pressure
    }

    /// Two interleaved readers at 0 and 1 MiB, `rounds` reads each.
    fn interleave(src: &Source, pool: &ZstdCursorPool, plain: &[u8], rounds: usize) {
        for i in 0..rounds {
            for offset in [i * 4096, MIB + i * 4096] {
                assert_eq!(
                    src.read(pool, offset, 4096).unwrap(),
                    plain[offset..offset + 4096]
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_keeps_interleaved_readers_apart() {
        for (budget, starts, cursors) in [(u64::MAX, 2, 2), (0, 8, 1)] {
            let (plain, stream, ctx) = single_frame(3 * MIB);
            let src = Source::new(stream, ctx);
            let pool = ZstdCursorPool::new(self::budget(budget), false);
            let (restarts, _) = stream_cursor_counters();
            for i in 0..8 {
                for offset in [i * 4096, MIB + i * 4096] {
                    let got = src.read(&pool, offset, 4096).unwrap();
                    assert_eq!(got, plain[offset..offset + 4096]);
                }
            }
            // With no budget the pool keeps one cursor, and every read of the lower reader
            // after the first restarts it.
            assert_eq!(src.starts(), starts, "budget {budget}");
            assert_eq!(pool.0.state.lock().unwrap().len(), cursors);
            // Every start after the first is a restart; other tests add to the total.
            assert!(stream_cursor_counters().0 - restarts >= (starts - cursors) as u64);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_continues_the_nearest_cursor_below() {
        let (plain, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        let pool = ZstdCursorPool::new(budget(u64::MAX), false);
        src.read(&pool, 2 * MIB, 4096).unwrap();
        src.read(&pool, 0, 4096).unwrap();
        assert_eq!(positions(&pool), [4096, 2 * MIB as u64 + 4096]);
        // Both cursors are below; the nearer one continues, and the other stays where it was.
        let got = src.read(&pool, 2 * MIB + 8192, 4096).unwrap();
        assert_eq!(got, plain[2 * MIB + 8192..2 * MIB + 12288]);
        assert_eq!(positions(&pool), [4096, 2 * MIB as u64 + 12288]);
        src.read(&pool, MIB, 4096).unwrap();
        assert_eq!(
            positions(&pool),
            [MIB as u64 + 4096, 2 * MIB as u64 + 12288]
        );
        assert_eq!(src.starts(), 2);
        // The measured size covers the input buffer and the decoder's window.
        assert!(pool.0.cursor_size.load(Ordering::Relaxed) > ZstdStreamCursor::READ_SIZE + MIB);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_drops_a_cursor_whose_read_failed() {
        let (plain, stream, ctx) = single_frame(MIB);
        let src = Source::new(stream, ctx);
        let pool = ZstdCursorPool::new(budget(u64::MAX), false);
        src.read(&pool, 0, 4096).unwrap();
        assert!(src.read(&pool, MIB - 100, 4096).is_err());
        assert!(positions(&pool).is_empty(), "the failed cursor is gone");
        assert_eq!(src.read(&pool, 8192, 100).unwrap(), plain[8192..8292]);
        assert_eq!(pool.0.state.lock().unwrap().len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_serves_concurrent_readers() {
        let (plain, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        let pool = ZstdCursorPool::new(budget(u64::MAX), false);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            for base in [0, 2 * MIB] {
                let (src, pool, barrier, plain) = (&src, &pool, &barrier, &plain);
                s.spawn(move || {
                    for i in 0..16 {
                        barrier.wait();
                        let offset = base + i * 8192;
                        let got = src.read(pool, offset, 8192).unwrap();
                        assert_eq!(got, plain[offset..offset + 8192]);
                    }
                });
            }
        });
        assert!(pool.0.state.lock().unwrap().len() <= 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_reads_match_the_plain_data_in_any_order() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |bound: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % bound
        };
        for budget in [u64::MAX, 0] {
            let (plain, stream, ctx) = single_frame(2 * MIB);
            let src = Source::new(stream, ctx);
            let pool = ZstdCursorPool::new(self::budget(budget), false);
            for _ in 0..64 {
                let offset = next(plain.len());
                let len = 1 + next((plain.len() - offset).min(64 * 1024));
                let got = src.read(&pool, offset, len).unwrap();
                assert_eq!(got, plain[offset..offset + len], "{offset}+{len}");
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_short_of_budget_frees_another_pools_idle_cursor() {
        let (_, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        let rich = ZstdCursorPool::new(budget(u64::MAX), true);
        src.read(&rich, 2 * MIB, 4096).unwrap();
        src.read(&rich, 0, 4096).unwrap();
        assert_eq!(rich.0.state.lock().unwrap().len(), 2);

        let poor = ZstdCursorPool::new(budget(0), true);
        src.read(&poor, 2 * MIB, 4096).unwrap();
        src.read(&poor, 0, 4096).unwrap();
        // The other pool's least recently used cursor goes; it keeps its last one.
        assert_eq!(positions(&rich), [4096]);
        assert_eq!(positions(&poor), [4096]);
        src.read(&poor, 2 * MIB, 4096).unwrap();
        assert_eq!(positions(&rich), [4096]);
    }

    /// Low pressure admits a cursor per interleaved reader; once pressure is signalled the idle
    /// extra goes, and no other is added while it lasts.
    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pressure_decides_whether_a_blob_gets_more_cursors() {
        let (plain, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        // A window no test outlasts: a signalled pressure stays high for the whole test.
        let pressure = pressure(3_600_000);
        let pool = ZstdCursorPool::following(Some(CursorLimits::new(4)), true, pressure);
        interleave(&src, &pool, &plain, 4);
        assert_eq!(pool.0.state.lock().unwrap().len(), 2);
        assert_eq!(src.starts(), 2);

        let (_, refused) = pressure_counters();
        assert_eq!(pressure.signal(), 1, "the idle extra is released");
        assert_eq!(pool.0.state.lock().unwrap().len(), 1);
        interleave(&src, &pool, &plain, 4);
        assert_eq!(
            pool.0.state.lock().unwrap().len(),
            1,
            "no extra under pressure"
        );
        assert!(pressure_counters().1 > refused);
    }

    /// Pressure ends a trigger window after its last event.
    #[test]
    fn pressure_is_low_again_a_window_after_the_last_event() {
        assert_eq!(pressure(0).is_low(), None, "no monitor");
        let pressure = pressure(1);
        assert_eq!(pressure.is_low(), Some(true));
        pressure.signal();
        assert_eq!(pressure.is_low(), Some(false));
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(pressure.is_low(), Some(true));
    }

    /// A pressure event releases idle cursors beyond a blob's first, never the one in use.
    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pressure_releases_only_idle_extra_cursors() {
        let (_, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        let pressure = pressure(3_600_000);
        let busy = ZstdCursorPool::following(Some(CursorLimits::new(4)), true, pressure);
        let idle = ZstdCursorPool::following(Some(CursorLimits::new(4)), true, pressure);
        for pool in [&busy, &idle] {
            src.read(pool, 2 * MIB, 4096).unwrap();
            src.read(pool, MIB, 4096).unwrap();
            src.read(pool, 0, 4096).unwrap();
            assert_eq!(pool.0.state.lock().unwrap().len(), 3);
        }
        let mut lease = busy.checkout(&src.ctx, 4096).unwrap();
        // `busy` keeps the cursor in use and loses both free ones; `idle` keeps its most recent.
        assert_eq!(pressure.signal(), 4);
        assert_eq!(positions(&busy), Vec::<u64>::new());
        assert_eq!(positions(&idle), [4096]);
        lease.keep = true;
        drop(lease);
        assert_eq!(positions(&busy), [4096]);
    }

    /// Without a pressure monitor, a blob gets more cursors only within an explicit byte cap.
    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn without_pressure_a_blob_gets_more_cursors_only_within_a_cap() {
        for (budget, cursors) in [(None, 1), (Some(u64::MAX), 2)] {
            let (plain, stream, ctx) = single_frame(3 * MIB);
            let src = Source::new(stream, ctx);
            let limits = CursorLimits {
                budget,
                per_blob: 4,
            };
            let pool = ZstdCursorPool::following(Some(limits), false, pressure(0));
            interleave(&src, &pool, &plain, 4);
            assert_eq!(pool.0.state.lock().unwrap().len(), cursors, "{budget:?}");
        }
    }

    /// With the default 4 daemon threads, no byte cap and low pressure, a blob whose frame has an
    /// 8 MiB window (zstd -19) gets a cursor per interleaved reader.
    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn default_limits_admit_more_cursors_for_an_8_mib_window() {
        use zstd::zstd_safe::CParameter;
        let plain = pattern(24 * MIB, 3);
        let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
        encoder.set_parameter(CParameter::WindowLog(23)).unwrap();
        std::io::Write::write_all(&mut encoder, &plain).unwrap();
        let stream = encoder.finish().unwrap();
        let ctx = ZranContext {
            in_offset: 0,
            out_offset: 0,
            in_len: stream.len() as u32,
            out_len: plain.len() as u32,
            ctx_byte: 0,
            ctx_bits: 0,
            dict: Vec::new(),
        };
        let src = Source::new(stream, ctx);
        let pool =
            ZstdCursorPool::following(Some(CursorLimits::new(4)), false, pressure(3_600_000));
        for i in 0..4 {
            for offset in [i * 4096, 16 * MIB + i * 4096] {
                assert_eq!(
                    src.read(&pool, offset, 4096).unwrap(),
                    plain[offset..offset + 4096]
                );
            }
        }
        let size = pool.0.cursor_size.load(Ordering::Relaxed);
        assert!(size > 8 * MIB, "the window is allocated: {size}");
        assert_eq!(pool.0.state.lock().unwrap().len(), 2);
        assert_eq!(src.starts(), 2);
    }

    /// A blob gets no more cursors than reads of its image can be in flight; past that the least
    /// recently used one restarts.
    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn pool_holds_at_most_per_blob_cursors() {
        let (plain, stream, ctx) = single_frame(3 * MIB);
        let src = Source::new(stream, ctx);
        let limits = CursorLimits {
            budget: Some(u64::MAX),
            per_blob: 2,
        };
        let pool = ZstdCursorPool::new(Some(limits), false);
        for offset in [2 * MIB, MIB, 0] {
            assert_eq!(
                src.read(&pool, offset, 4096).unwrap(),
                plain[offset..offset + 4096]
            );
        }
        // The third read found both cursors above it and restarted the older one (at 2 MiB).
        assert_eq!(positions(&pool), [4096, MIB as u64 + 4096]);
        assert_eq!(src.starts(), 3);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zstd library")]
    fn moving_on_to_the_next_context_is_not_a_restart() {
        let (a, b) = (pattern(64 * 1024, 1), pattern(64 * 1024, 2));
        let (fa, fb) = (frame(&a), frame(&b));
        let stream = [fa.clone(), fb.clone()].concat();
        let ctx = |in_offset: usize, in_len: usize, out_len: usize| ZranContext {
            in_offset: in_offset as u64,
            out_offset: 0,
            in_len: in_len as u32,
            out_len: out_len as u32,
            ctx_byte: 0,
            ctx_bits: 0,
            dict: Vec::new(),
        };
        let (ctx_a, ctx_b) = (ctx(0, fa.len(), a.len()), ctx(fa.len(), fb.len(), b.len()));
        let read_at = |buf: &mut [u8], off: u64| {
            let off = off as usize;
            let n = buf.len().min(stream.len() - off);
            buf[..n].copy_from_slice(&stream[off..off + n]);
            io::Result::Ok(n)
        };
        let mut cursor = None;
        let mut tail = vec![0u8; 4096];
        let end = (a.len() - tail.len()) as u64;
        ZstdStreamCursor::read(&mut cursor, &ctx_a, end, &mut tail, read_at).unwrap();
        // A sequential read goes on at the start of the next frame: nothing is decoded again.
        assert!(!ZstdStreamCursor::is_restart(cursor.as_ref(), &ctx_b, 0));
        // A read behind the position in the same frame decodes it again from its start.
        assert!(ZstdStreamCursor::is_restart(cursor.as_ref(), &ctx_a, 0));
        assert!(!ZstdStreamCursor::is_restart(
            cursor.as_ref(),
            &ctx_a,
            end + 4096
        ));
        assert!(!ZstdStreamCursor::is_restart(None, &ctx_a, 0));
    }

    #[test]
    fn stream_cursor_rejects_a_context_past_the_offset_space() {
        let ctx = ZranContext {
            in_offset: u64::MAX,
            out_offset: 0,
            in_len: 1,
            out_len: 1,
            ctx_byte: 0,
            ctx_bits: 0,
            dict: Vec::new(),
        };
        let mut cursor = None;
        let mut out = [0u8; 1];
        let err = ZstdStreamCursor::read(&mut cursor, &ctx, 0, &mut out, |_, _| Ok(0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
