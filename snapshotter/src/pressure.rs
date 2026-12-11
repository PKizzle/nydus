// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Pressure gate for background conversions: before each `nydus-image` step, wait while Linux
//! pressure stall information (PSI) shows the node short of CPU, memory or I/O, up to a cap per
//! conversion. Thresholds and their derivation: "Pressure gate" in docs/operations.md.

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tracing::{debug, info, warn};

/// Conversion steps that waited for pressure to clear (one per step, however long it waited).
pub static DEFERRED_STEPS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Conversion steps that ran under pressure because their conversion had used up `max_defer`.
pub static FORCED_STEPS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Conversion steps waiting for pressure to clear right now.
pub static DEFERRING_STEPS: AtomicU64 = AtomicU64::new(0);

const MEMORY_PRESSURE: &str = "/proc/pressure/memory";
const IO_PRESSURE: &str = "/proc/pressure/io";

/// The averages of one PSI file, in percent. A missing `full` line (CPU before Linux 5.13)
/// reads as zero.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Psi {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub full_avg10: f64,
}

/// Parse the text of a PSI file (`some avg10=… avg60=… avg300=… total=…`, then a `full` line).
pub fn parse(text: &str) -> Option<Psi> {
    let mut psi = Psi::default();
    let mut some = false;
    for line in text.lines() {
        let kind = line.split_whitespace().next();
        let avg = |key: &str| {
            line.split_whitespace()
                .find_map(|f| f.strip_prefix(key)?.strip_prefix('=')?.parse::<f64>().ok())
        };
        match kind {
            Some("some") => {
                psi.some_avg10 = avg("avg10")?;
                psi.some_avg60 = avg("avg60")?;
                some = true;
            }
            Some("full") => psi.full_avg10 = avg("avg10")?,
            _ => {}
        }
    }
    some.then_some(psi)
}

/// Thresholds in percent; the gate waits while any one is exceeded.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Thresholds {
    pub cpu_some_avg60: f64,
    pub memory_some_avg10: f64,
    pub memory_full_avg10: f64,
    pub io_full_avg10: f64,
}

/// One reading of the three resources; `None` where the file is missing or unreadable.
#[derive(Clone, Copy, Debug, Default)]
pub struct Readings {
    pub cpu: Option<Psi>,
    pub memory: Option<Psi>,
    pub io: Option<Psi>,
}

impl Thresholds {
    /// The first exceeded threshold, as `(name, value, threshold)`.
    pub fn exceeded(&self, r: &Readings) -> Option<(&'static str, f64, f64)> {
        [
            (
                "cpu some avg60",
                r.cpu.map(|p| p.some_avg60),
                self.cpu_some_avg60,
            ),
            (
                "memory some avg10",
                r.memory.map(|p| p.some_avg10),
                self.memory_some_avg10,
            ),
            (
                "memory full avg10",
                r.memory.map(|p| p.full_avg10),
                self.memory_full_avg10,
            ),
            (
                "io full avg10",
                r.io.map(|p| p.full_avg10),
                self.io_full_avg10,
            ),
        ]
        .into_iter()
        .find_map(|(name, value, limit)| value.filter(|v| *v > limit).map(|v| (name, v, limit)))
    }
}

/// A validated `[snapshotter.auto_zran.pressure]` section.
#[derive(Clone, Debug, PartialEq)]
pub struct PressureGate {
    pub cpu_pressure_file: PathBuf,
    pub thresholds: Thresholds,
    pub recheck: Duration,
    pub max_defer: Duration,
}

impl PressureGate {
    /// Wait until no threshold is exceeded, or until this conversion has waited `max_defer` in
    /// total (`waited` carries that total across the conversion's steps). Blocks the thread.
    pub fn wait(&self, step: &str, waited: &mut Duration) {
        wait_with(self, step, waited, || self.read(), std::thread::sleep);
    }

    fn read(&self) -> Readings {
        let readings = Readings {
            cpu: read_psi(&self.cpu_pressure_file),
            memory: read_psi(Path::new(MEMORY_PRESSURE)),
            io: read_psi(Path::new(IO_PRESSURE)),
        };
        if readings.cpu.is_none() && readings.memory.is_none() && readings.io.is_none() {
            static ONCE: Once = Once::new();
            ONCE.call_once(|| {
                debug!(
                    cpu = %self.cpu_pressure_file.display(),
                    "auto-zran pressure gate: no PSI readable (non-Linux, or a kernel without \
                     CONFIG_PSI / psi=0); conversions are not gated"
                )
            });
        }
        readings
    }
}

fn read_psi(path: &Path) -> Option<Psi> {
    parse(&std::fs::read_to_string(path).ok()?)
}

/// [`PressureGate::wait`] with the reader and the sleep injected.
fn wait_with(
    gate: &PressureGate,
    step: &str,
    waited: &mut Duration,
    mut read: impl FnMut() -> Readings,
    mut sleep: impl FnMut(Duration),
) {
    let mut deferring = false;
    while let Some((name, value, limit)) = gate.thresholds.exceeded(&read()) {
        if *waited >= gate.max_defer {
            FORCED_STEPS_TOTAL.fetch_add(1, Ordering::Relaxed);
            warn!(
                step,
                pressure = name,
                value,
                threshold = limit,
                waited_secs = waited.as_secs(),
                "auto-zran conversion step runs under pressure: this conversion has waited \
                 max_defer already"
            );
            break;
        }
        if !deferring {
            deferring = true;
            DEFERRED_STEPS_TOTAL.fetch_add(1, Ordering::Relaxed);
            DEFERRING_STEPS.fetch_add(1, Ordering::Relaxed);
            info!(
                step,
                pressure = name,
                value,
                threshold = limit,
                "auto-zran conversion step deferred while the node is under pressure"
            );
        }
        let delay = gate.recheck.min(gate.max_defer - *waited);
        sleep(delay);
        *waited += delay;
    }
    if deferring {
        DEFERRING_STEPS.fetch_sub(1, Ordering::Relaxed);
        debug!(
            step,
            waited_secs = waited.as_secs(),
            "auto-zran conversion step resumes"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim `/proc/pressure/{cpu,memory,io}` from a Raspberry Pi 4 (Linux 6.12).
    const CPU: &str = "some avg10=34.72 avg60=29.49 avg300=30.77 total=15609873949\n\
                       full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
    const MEMORY: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=27904073\n\
                          full avg10=0.00 avg60=0.00 avg300=0.00 total=11362413\n";
    const IO: &str = "some avg10=1.28 avg60=1.50 avg300=1.79 total=885547682\n\
                      full avg10=0.44 avg60=0.57 avg300=0.63 total=340659319\n";

    #[test]
    fn parses_proc_pressure_files() {
        let psi = |some_avg10, some_avg60, full_avg10| Psi {
            some_avg10,
            some_avg60,
            full_avg10,
        };
        assert_eq!(parse(CPU), Some(psi(34.72, 29.49, 0.0)));
        assert_eq!(parse(MEMORY), Some(psi(0.0, 0.0, 0.0)));
        assert_eq!(parse(IO), Some(psi(1.28, 1.50, 0.44)));
        // CPU before Linux 5.13 has no `full` line.
        assert_eq!(
            parse("some avg10=80.00 avg60=60.00 avg300=1.00 total=1\n"),
            Some(psi(80.0, 60.0, 0.0))
        );
        assert_eq!(parse(""), None);
        assert_eq!(parse("some avg10=x avg60=1 avg300=1 total=1\n"), None);
    }

    const THRESHOLDS: Thresholds = Thresholds {
        cpu_some_avg60: 50.0,
        memory_some_avg10: 1.0,
        memory_full_avg10: 0.5,
        io_full_avg10: 5.0,
    };

    fn readings(cpu60: f64, mem_some10: f64, mem_full10: f64, io_full10: f64) -> Readings {
        Readings {
            cpu: Some(Psi {
                some_avg10: 100.0, // never gated on: only avg60 counts for CPU
                some_avg60: cpu60,
                full_avg10: 100.0,
            }),
            memory: Some(Psi {
                some_avg10: mem_some10,
                some_avg60: 100.0,
                full_avg10: mem_full10,
            }),
            io: Some(Psi {
                some_avg10: 100.0,
                some_avg60: 100.0,
                full_avg10: io_full10,
            }),
        }
    }

    #[test]
    fn each_threshold_gates_on_its_own_average() {
        let cases = [
            (readings(50.0, 1.0, 0.5, 5.0), None),
            (readings(50.1, 0.0, 0.0, 0.0), Some("cpu some avg60")),
            (readings(0.0, 1.1, 0.0, 0.0), Some("memory some avg10")),
            (readings(0.0, 0.0, 0.6, 0.0), Some("memory full avg10")),
            (readings(0.0, 0.0, 0.0, 5.1), Some("io full avg10")),
            (Readings::default(), None),
        ];
        for (r, expected) in cases {
            assert_eq!(THRESHOLDS.exceeded(&r).map(|e| e.0), expected, "{r:?}");
        }
    }

    fn gate(max_defer: Duration) -> PressureGate {
        PressureGate {
            cpu_pressure_file: PathBuf::new(),
            thresholds: THRESHOLDS,
            recheck: Duration::from_secs(10),
            max_defer,
        }
    }

    /// Runs the gate over `pressured` readings (true: over a threshold; the last repeats) and
    /// returns the sleeps it made.
    fn run(gate: &PressureGate, pressured: &[bool], waited: &mut Duration) -> Vec<u64> {
        let mut reads = 0;
        let mut sleeps = Vec::new();
        wait_with(
            gate,
            "test",
            waited,
            || {
                let p = pressured[reads.min(pressured.len() - 1)];
                reads += 1;
                if p {
                    readings(90.0, 0.0, 0.0, 0.0)
                } else {
                    readings(10.0, 0.0, 0.0, 0.0)
                }
            },
            |d| sleeps.push(d.as_secs()),
        );
        sleeps
    }

    #[test]
    fn waits_in_recheck_steps_until_pressure_clears() {
        let mut waited = Duration::ZERO;
        let g = gate(Duration::from_secs(3600));
        assert!(run(&g, &[false], &mut waited).is_empty());
        assert_eq!(run(&g, &[true, true, false], &mut waited), [10, 10]);
        assert_eq!(waited, Duration::from_secs(20));
    }

    #[test]
    fn max_defer_caps_the_wait_across_a_conversions_steps() {
        let g = gate(Duration::from_secs(25));
        let mut waited = Duration::ZERO;
        // The last sleep is cut to what is left of max_defer, then the step runs anyway.
        assert_eq!(run(&g, &[true], &mut waited), [10, 10, 5]);
        // A later step of the same conversion no longer waits.
        assert!(run(&g, &[true], &mut waited).is_empty());
        assert_eq!(waited, Duration::from_secs(25));
    }
}
