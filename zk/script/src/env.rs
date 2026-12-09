//! Detection of what this machine can do for real proving.
//!
//! Requirements are taken from the SP1 documentation (hardware requirements page) and from the
//! size of the published v6.1.0 Groth16 circuit archive:
//!
//! * STARK stages (core, compress, shrink, wrap) on CPU: 16 GB RAM or more, many cores.
//! * Groth16 wrap (gnark): about 14 GB RAM for the prover process. It runs inside Docker unless
//!   the CLI was built with `--features native-gnark` (needs Go), so the Docker VM must be
//!   allowed at least 16 GB.
//! * Groth16 circuit artifacts: a 6.2 GB download that unpacks to roughly twice that.

use std::{path::PathBuf, process::Command};

use serde::Serialize;

const GIB: u64 = 1024 * 1024 * 1024;

/// Minimum physical memory for local Groth16 proving.
pub const MIN_RAM_BYTES: u64 = 16 * GIB;
/// Memory the Docker VM must offer for the gnark wrap.
pub const MIN_DOCKER_MEMORY_BYTES: u64 = 16 * GIB;
/// Free disk space needed to download and unpack the Groth16 circuit artifacts.
pub const MIN_ARTIFACT_DISK_BYTES: u64 = 20 * GIB;
/// Size of `v6.1.0-groth16.tar.gz` on the Succinct artifact bucket.
pub const ARTIFACT_DOWNLOAD_BYTES: u64 = 6_211_807_514;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub total_memory_bytes: Option<u64>,
    pub docker_available: bool,
    pub docker_memory_bytes: Option<u64>,
    /// Whether this binary wraps with a natively built gnark instead of Docker.
    pub native_gnark: bool,
    pub groth16_artifacts_dir: Option<String>,
    pub groth16_artifacts_installed: bool,
    pub free_disk_bytes: Option<u64>,
    /// Whether a local Groth16 proof is expected to succeed here.
    pub groth16_feasible: bool,
    /// Everything that stands in the way, in plain words.
    pub blockers: Vec<String>,
    pub requirements: Requirements,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Requirements {
    pub min_memory_bytes: u64,
    pub min_docker_memory_bytes: u64,
    pub min_free_disk_bytes_without_artifacts: u64,
    pub artifact_download_bytes: u64,
    pub notes: &'static str,
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn total_memory() -> Option<u64> {
    if cfg!(target_os = "macos") {
        command_output("sysctl", &["-n", "hw.memsize"])?.parse().ok()
    } else {
        let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = meminfo.lines().find(|line| line.starts_with("MemTotal:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kib * 1024)
    }
}

fn docker_memory() -> Option<u64> {
    command_output("docker", &["info", "--format", "{{.MemTotal}}"])?.parse().ok()
}

fn artifacts_dir() -> Option<PathBuf> {
    let base = match std::env::var("SP1_GROTH16_CIRCUIT_PATH") {
        Ok(path) => PathBuf::from(path),
        Err(_) => PathBuf::from(std::env::var("HOME").ok()?).join(".sp1/circuits/groth16"),
    };
    Some(base.join(sp1_sdk::SP1_CIRCUIT_VERSION.trim()))
}

fn free_disk(path: &std::path::Path) -> Option<u64> {
    // Walk up to the first existing ancestor: the artifact directory may not exist yet.
    let existing = path.ancestors().find(|p| p.exists())?;
    let out = command_output("df", &["-Pk", existing.to_str()?])?;
    let kib: u64 = out.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()?;
    Some(kib * 1024)
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB as f64)
}

pub fn detect() -> Environment {
    let total_memory_bytes = total_memory();
    let docker_memory_bytes = docker_memory();
    let docker_available = docker_memory_bytes.is_some();
    let native_gnark = cfg!(feature = "native-gnark");
    let dir = artifacts_dir();
    let installed = dir.as_ref().is_some_and(|d| d.join(".complete").exists());
    let free_disk_bytes = dir.as_deref().and_then(free_disk);

    let mut blockers = Vec::new();
    match total_memory_bytes {
        Some(mem) if mem < MIN_RAM_BYTES => blockers.push(format!(
            "physical memory is {}, SP1 proving needs at least {}",
            gib(mem),
            gib(MIN_RAM_BYTES)
        )),
        None => blockers.push("could not determine physical memory".into()),
        _ => {}
    }
    if !native_gnark {
        match docker_memory_bytes {
            None => blockers.push(
                "Docker is not running; the Groth16 wrap runs in the sp1-gnark image \
                 (or build with --features native-gnark, which needs Go)"
                    .into(),
            ),
            Some(mem) if mem < MIN_DOCKER_MEMORY_BYTES => blockers.push(format!(
                "Docker is limited to {}, the Groth16 wrap needs about 14 GiB (allow at least {})",
                gib(mem),
                gib(MIN_DOCKER_MEMORY_BYTES)
            )),
            _ => {}
        }
    }
    if !installed {
        match free_disk_bytes {
            Some(free) if free < MIN_ARTIFACT_DISK_BYTES => blockers.push(format!(
                "Groth16 circuit artifacts are not installed and only {} of disk is free; the \
                 {} download needs about {} to unpack",
                gib(free),
                gib(ARTIFACT_DOWNLOAD_BYTES),
                gib(MIN_ARTIFACT_DISK_BYTES)
            )),
            None => blockers.push("could not determine free disk space".into()),
            _ => {}
        }
    }
    // A machine with exactly the minimum memory cannot hold the STARK prover and a 14 GiB gnark
    // process next to an operating system.
    if let Some(mem) = total_memory_bytes {
        if mem >= MIN_RAM_BYTES && mem < 2 * MIN_RAM_BYTES {
            blockers.push(format!(
                "{} of memory is the documented minimum; expect heavy swapping, 32 GiB or more is \
                 the practical requirement for a local Groth16 proof",
                gib(mem)
            ));
        }
    }

    // Test hook. It can only add a blocker, never remove one, so it cannot enable proving.
    if std::env::var_os("BZPROVE_SIMULATE_UNFIT").is_some() {
        blockers.push("BZPROVE_SIMULATE_UNFIT is set (test hook that disables local proving)".into());
    }

    Environment {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        cpu_cores: std::thread::available_parallelism().map(usize::from).unwrap_or(1),
        total_memory_bytes,
        docker_available,
        docker_memory_bytes,
        native_gnark,
        groth16_artifacts_dir: dir.map(|d| d.display().to_string()),
        groth16_artifacts_installed: installed,
        free_disk_bytes,
        groth16_feasible: blockers.is_empty(),
        blockers,
        requirements: Requirements {
            min_memory_bytes: MIN_RAM_BYTES,
            min_docker_memory_bytes: MIN_DOCKER_MEMORY_BYTES,
            min_free_disk_bytes_without_artifacts: MIN_ARTIFACT_DISK_BYTES,
            artifact_download_bytes: ARTIFACT_DOWNLOAD_BYTES,
            notes: "Recommended: Linux x86_64, 16+ cores, 32 GiB RAM or more, Docker with at \
                    least 16 GiB. GPU proving needs CUDA on Linux x86_64.",
        },
    }
}

/// Peak resident set size and CPU time of this process, for the private metrics file.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceUsage {
    pub peak_rss_bytes: Option<u64>,
    pub user_cpu_ms: Option<u64>,
    pub system_cpu_ms: Option<u64>,
}

pub fn resource_usage() -> ResourceUsage {
    // SAFETY: getrusage only writes into the zero-initialised struct we pass.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        (libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0).then_some(usage)
    };
    let Some(usage) = usage else {
        return ResourceUsage { peak_rss_bytes: None, user_cpu_ms: None, system_cpu_ms: None };
    };
    // ru_maxrss is bytes on macOS and kibibytes on Linux.
    let rss = usage.ru_maxrss as u64 * if cfg!(target_os = "macos") { 1 } else { 1024 };
    let millis = |tv: libc::timeval| tv.tv_sec as u64 * 1000 + tv.tv_usec as u64 / 1000;
    ResourceUsage {
        peak_rss_bytes: Some(rss),
        user_cpu_ms: Some(millis(usage.ru_utime)),
        system_cpu_ms: Some(millis(usage.ru_stime)),
    }
}
