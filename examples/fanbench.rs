// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Memory/thread/latency probe for many in-process fanotify daemons, the way the snapshotter
//! runs them: one `create_daemon` per image in a single process, mimalloc as the allocator.
//!
//! `fanbench <base> <images> <threads> <readers> <idle_secs>`: `<base>/img<i>/` holds
//! `config.json`, `stage/bootstrap` and `mnt/`. Prints process metrics when idle, right after
//! every image was read cold by `<readers>` threads each, and after `<idle_secs>`.
//! Linux only; needs root and an ext4 base.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(target_os = "linux")]
fn main() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let args: Vec<String> = std::env::args().collect();
    let base = std::path::PathBuf::from(&args[1]);
    let images: usize = args[2].parse().unwrap();
    let threads = &args[3];
    let readers: usize = args[4].parse().unwrap();
    let idle: u64 = args[5].parse().unwrap();

    report("baseline");
    let mut daemons = Vec::new();
    for i in 0..images {
        let dir = base.join(format!("img{i}"));
        // As nydusd does: `from_file` fills in the derived config fields.
        let cfg = serde_json::to_value(
            nydus_api::config::BlobCacheList::from_file(dir.join("config.json")).unwrap(),
        )
        .unwrap();
        let poll = mio::Poll::new().unwrap();
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(1)).unwrap());
        let bti = nydus_api::BuildTimeInfo {
            package_ver: String::new(),
            git_commit: String::new(),
            build_time: String::new(),
            profile: String::new(),
            rustc: String::new(),
        };
        let d = nydus_service::create_daemon(
            Some(format!("img{i}")),
            None,
            Some(dir.join("stage").to_str().unwrap()),
            Some(dir.join("mnt").to_str().unwrap()),
            Some(threads),
            Some(cfg),
            bti,
            waker,
            None::<&std::path::Path>,
            false,
        )
        .expect("create_daemon");
        daemons.push((d, poll));
    }
    std::thread::sleep(Duration::from_secs(2));
    report("idle");

    // Cold read of every file of every image, all images at once.
    let lat = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now();
    std::thread::scope(|s| {
        for i in 0..images {
            let mnt = base.join(format!("img{i}/mnt"));
            let mut files = Vec::new();
            walk(&mnt, &mut files);
            let files = Arc::new(Mutex::new(files));
            let t0 = Instant::now();
            let done = Arc::new(std::sync::atomic::AtomicUsize::new(readers));
            for _ in 0..readers {
                let (files, lat, done) = (files.clone(), lat.clone(), done.clone());
                s.spawn(move || {
                    // One small buffer per reader, so the harness adds little heap of its own.
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let Some(f) = files.lock().unwrap().pop() else {
                            break;
                        };
                        let t = Instant::now();
                        let mut file = std::fs::File::open(&f).expect("open");
                        while std::io::Read::read(&mut file, &mut buf).expect("read") > 0 {}
                        lat.lock().unwrap().push(t.elapsed().as_micros() as u64);
                    }
                    if done.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
                        println!("image {i} read in {:?}", t0.elapsed());
                    }
                });
            }
        }
    });
    let wall = start.elapsed();
    let mut l = lat.lock().unwrap().clone();
    l.sort_unstable();
    let p = |q: f64| l[((l.len() - 1) as f64 * q) as usize] as f64 / 1000.0;
    println!(
        "READ wall={:.3}s files={} p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms",
        wall.as_secs_f64(),
        l.len(),
        p(0.5),
        p(0.95),
        p(0.99),
        p(1.0)
    );
    report("after-burst");
    std::thread::sleep(Duration::from_secs(idle));
    report("after-idle");
    // Exit without teardown: the harness script unmounts.
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            walk(&e.path(), out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

#[cfg(target_os = "linux")]
fn report(phase: &str) {
    let field = |text: &str, key: &str| -> u64 {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap();
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    // io_uring rings are kernel pages mapped into the process.
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let (mut rings, mut ring_rss, mut in_ring) = (0u64, 0u64, false);
    for l in smaps.lines() {
        if l.contains("io_uring") {
            in_ring = true;
            rings += 1;
        } else if l.starts_with("Rss:") && in_ring {
            ring_rss += field(l, "Rss:");
            in_ring = false;
        }
    }
    let uring_fds = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|p| p.to_string_lossy().contains("io_uring"))
        .count();
    println!(
        "METRIC phase={phase} threads={} rss_kb={} anon_kb={} uring_fds={uring_fds} \
         uring_maps={rings} uring_rss_kb={ring_rss} kstack_kb={} slab_unrecl_kb={}",
        field(&status, "Threads:"),
        field(&rollup, "Rss:"),
        field(&rollup, "Anonymous:"),
        field(&meminfo, "KernelStack:"),
        field(&meminfo, "SUnreclaim:"),
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {}
