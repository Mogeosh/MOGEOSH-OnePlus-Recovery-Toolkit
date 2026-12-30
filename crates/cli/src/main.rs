use clap::{Parser, Subcommand};
use mogeosh_core::avb::Vbmeta;
use mogeosh_core::gpt::Gpt;
use mogeosh_core::manifest::BackupManifest;
use mogeosh_core::safety::RecoveryPlan;
use mogeosh_core::simulator::run_demo;
use mogeosh_core::sparse::{inspect_file, overlay_files};
use mogeosh_core::VERSION;
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "mogeosh",
    version,
    about = "MOGEOSH OnePlus Recovery Toolkit — read-only first"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print version and safety posture.
    Version,
    /// Inspect host tools and Android devices without printing serial numbers.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Parse and validate a GPT image (primary or backup).
    Gpt {
        file: PathBuf,
        #[arg(long, default_value_t = 4096)]
        sector_size: u32,
        #[arg(long, default_value_t = 0)]
        base_lba: u64,
        #[arg(long)]
        json: bool,
    },
    /// Inspect vbmeta and optionally check a partition image hash.
    Vbmeta {
        file: PathBuf,
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        partition: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a recovery plan JSON. Never writes to a device.
    Plan {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run an in-memory simulator scenario.
    Simulate {
        #[arg(long, default_value = "happy")]
        scenario: String,
        #[arg(long)]
        json: bool,
    },
    /// Inspect an Android sparse image header without expanding it.
    SparseInfo {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Overlay sparse layers in order into a raw image (DONT_CARE preserves earlier bytes).
    SparseMerge {
        #[arg(long)]
        out: PathBuf,
        layers: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a deterministic SHA-256 backup manifest for a directory.
    ManifestCreate {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify a directory against a backup manifest.
    ManifestVerify {
        dir: PathBuf,
        manifest: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read-only Android build/storage diagnostics through adb (serials hidden).
    Android {
        #[arg(long)]
        json: bool,
    },
    /// Serve the local, read-only web dashboard on 127.0.0.1.
    Gui {
        #[arg(long, default_value_t = 8765)]
        port: u16,
    },
}

fn main() {
    let cli = Cli::parse();
    let code = match &cli.command {
        Commands::Version => {
            println!("mogeosh {VERSION}\nread-only default: true\nwrite execution: not enabled by this build");
            0
        }
        Commands::Doctor { json: as_json } => cmd_doctor(*as_json),
        Commands::Gpt {
            file,
            sector_size,
            base_lba,
            json: as_json,
        } => cmd_gpt(file, *sector_size, *base_lba, *as_json),
        Commands::Vbmeta {
            file,
            image,
            partition,
            json: as_json,
        } => cmd_vbmeta(file, image.as_deref(), partition.as_deref(), *as_json),
        Commands::Plan {
            file,
            json: as_json,
        } => cmd_plan(file, *as_json),
        Commands::Simulate {
            scenario,
            json: as_json,
        } => cmd_simulate(scenario, *as_json),
        Commands::SparseInfo {
            file,
            json: as_json,
        } => cmd_sparse_info(file, *as_json),
        Commands::SparseMerge {
            out,
            layers,
            json: as_json,
        } => cmd_sparse_merge(out, layers, *as_json),
        Commands::ManifestCreate {
            dir,
            out,
            json: as_json,
        } => cmd_manifest_create(dir, out, *as_json),
        Commands::ManifestVerify {
            dir,
            manifest,
            json: as_json,
        } => cmd_manifest_verify(dir, manifest, *as_json),
        Commands::Android { json: as_json } => cmd_android(*as_json),
        Commands::Gui { port } => cmd_gui(*port),
    };
    std::process::exit(code);
}

fn tool_status(tool: &str, args: &[&str]) -> (bool, usize, String) {
    match Command::new(tool).args(args).output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let count = text
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .count();
            (out.status.success(), count, String::new())
        }
        Err(e) => (false, 0, e.to_string()),
    }
}

fn cmd_doctor(as_json: bool) -> i32 {
    let (adb_ok, adb_count, adb_err) = tool_status("adb", &["devices"]);
    let (fb_ok, fb_count, fb_err) = tool_status("fastboot", &["devices"]);
    let edl_hint = "EDL: provider-specific 9008 driver required; no raw serial numbers are printed";
    let obj = json!({
        "version": VERSION,
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "adb": {"available": adb_ok, "device_count": adb_count, "error": adb_err},
        "fastboot": {"available": fb_ok, "device_count": fb_count, "error": fb_err},
        "edl": edl_hint,
        "safety": "read-only by default"
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
    } else {
        println!("MOGEOSH OnePlus Recovery Toolkit {VERSION}");
        println!(
            "platform: {} / {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!(
            "adb: {} (devices: {})",
            if adb_ok { "found" } else { "not found" },
            adb_count
        );
        println!(
            "fastboot: {} (devices: {})",
            if fb_ok { "found" } else { "not found" },
            fb_count
        );
        println!("{edl_hint}");
        println!("safety: read-only by default");
    }
    0
}

fn cmd_gpt(file: &PathBuf, sector_size: u32, base_lba: u64, as_json: bool) -> i32 {
    let data = match fs::read(file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", file.display());
            return 2;
        }
    };
    match Gpt::parse(&data, sector_size, base_lba) {
        Ok(g) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&g).unwrap_or_default());
            } else {
                println!(
                    "GPT at LBA {} ({} sectors, {} bytes)",
                    g.header_lba,
                    g.partitions.len(),
                    data.len()
                );
                println!(
                    "valid: header_crc={} entries_crc={}",
                    g.validation.header_crc_ok, g.validation.entries_crc_ok
                );
                for p in &g.partitions {
                    println!(
                        "{:>4}  {:<28} {:>12}..{:<12} {:>9} sectors  attrs=0x{:016x}",
                        p.index, p.name, p.first_lba, p.last_lba, p.sectors, p.attributes
                    );
                }
            }
            if g.is_valid() {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

fn cmd_vbmeta(
    file: &PathBuf,
    image: Option<&std::path::Path>,
    partition: Option<&str>,
    as_json: bool,
) -> i32 {
    let data = match fs::read(file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", file.display());
            return 2;
        }
    };
    match Vbmeta::parse(&data) {
        Ok(v) => {
            let mut check = None;
            if let (Some(img_path), Some(part)) = (image, partition) {
                match fs::read(img_path) {
                    Ok(img) => match v.verify_hash(part, &img) {
                        Ok(c) => check = Some(c),
                        Err(e) => {
                            eprintln!("hash check error: {e}");
                            return 2;
                        }
                    },
                    Err(e) => {
                        eprintln!("error: cannot read image: {e}");
                        return 2;
                    }
                }
            }
            let out =
                json!({"header": v.header, "descriptors": v.descriptors, "hash_check": check});
            if as_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!(
                    "AVB0: required {}.{}; descriptors={}; rollback_location={}",
                    v.header.required_major,
                    v.header.required_minor,
                    v.descriptors.len(),
                    v.header.rollback_index_location
                );
                for d in &v.descriptors {
                    match d {
                        mogeosh_core::avb::Descriptor::Hash {
                            partition_name,
                            image_size,
                            digest_hex,
                            ..
                        } => println!(
                            "hash {partition_name}: size={image_size} digest={}…",
                            &digest_hex[..digest_hex.len().min(16)]
                        ),
                        mogeosh_core::avb::Descriptor::ChainPartition {
                            partition_name,
                            public_key_len,
                            ..
                        } => println!("chain {partition_name}: public_key={public_key_len} bytes"),
                        mogeosh_core::avb::Descriptor::Property { key, value } => {
                            println!("prop {key}={value}")
                        }
                        mogeosh_core::avb::Descriptor::Unknown { tag, length } => {
                            println!("descriptor tag={tag} len={length}")
                        }
                    }
                }
                if let Some(c) = check {
                    println!("hash check {}: {} ({})", c.partition, c.match_, c.reason);
                    return if c.match_ { 0 } else { 1 };
                }
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

fn cmd_plan(file: &PathBuf, as_json: bool) -> i32 {
    let raw = match fs::read_to_string(file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", file.display());
            return 2;
        }
    };
    let plan: RecoveryPlan = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid plan JSON: {e}");
            return 2;
        }
    };
    let report = plan.validate();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("plan digest: {}", report.plan_sha256);
        println!(
            "allowed: {} | read_only: {} | writes: {} | protected: {} | unknown: {}",
            report.allowed,
            report.read_only,
            report.write_count,
            report.protected_count,
            report.unknown_count
        );
        for v in &report.violations {
            println!("refusal: {v}");
        }
    }
    if report.allowed {
        0
    } else {
        1
    }
}

fn cmd_simulate(scenario: &str, as_json: bool) -> i32 {
    match run_demo(scenario) {
        Ok(r) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            } else {
                println!(
                    "scenario={} completed={}/{} protected_refused={} fault_detected={} plan={}",
                    r.scenario,
                    r.completed_writes,
                    r.planned_writes,
                    r.protected_refused,
                    r.fault_detected,
                    r.plan_sha256
                );
            }
            0
        }
        Err(e) => {
            eprintln!("simulation error: {e}");
            2
        }
    }
}

fn cmd_gui(port: u16) -> i32 {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: cannot bind 127.0.0.1:{port}: {e}");
            return 2;
        }
    };
    println!("GUI: http://127.0.0.1:{port}");
    for stream in listener.incoming().flatten() {
        if let Err(e) = handle_http(stream) {
            eprintln!("http error: {e}");
        }
    }
    0
}

fn handle_http(mut stream: TcpStream) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf)?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/");
    let (status, content_type, body) = if path == "/api/status" {
        let (adb_ok, adb_count, _) = tool_status("adb", &["devices"]);
        let (fb_ok, fb_count, _) = tool_status("fastboot", &["devices"]);
        let body = serde_json::to_string(&json!({
            "version": VERSION,
            "adb": {"available": adb_ok, "device_count": adb_count},
            "fastboot": {"available": fb_ok, "device_count": fb_count},
            "read_only": true
        }))
        .unwrap_or_default();
        ("200 OK", "application/json", body)
    } else {
        (
            "200 OK",
            "text/html; charset=utf-8",
            include_str!("../assets/index.html").to_string(),
        )
    };
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(response.as_bytes())
}

fn cmd_sparse_info(file: &Path, as_json: bool) -> i32 {
    match inspect_file(file) {
        Ok(h) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&h).unwrap_or_default());
            } else {
                println!(
                    "sparse: block_size={} total_blocks={} total_chunks={} expanded_bytes={}",
                    h.block_size,
                    h.total_blocks,
                    h.total_chunks,
                    h.total_blocks as u64 * h.block_size as u64
                );
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

fn cmd_sparse_merge(out: &Path, layers: &[PathBuf], as_json: bool) -> i32 {
    if layers.is_empty() {
        eprintln!("error: at least one sparse layer is required");
        return 2;
    }
    let refs: Vec<&std::path::Path> = layers.iter().map(|p| p.as_path()).collect();
    match overlay_files(&refs, out) {
        Ok(s) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            } else {
                println!(
                    "overlay: layers={} bytes={} sha256={}",
                    s.layers, s.bytes, s.sha256
                );
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

fn cmd_manifest_create(dir: &Path, out: &PathBuf, as_json: bool) -> i32 {
    match BackupManifest::create(dir, Some(out)) {
        Ok(m) => {
            let text = match serde_json::to_string_pretty(&m) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            };
            if let Err(e) = fs::write(out, text) {
                eprintln!("error: cannot write manifest: {e}");
                return 2;
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&m).unwrap_or_default());
            } else {
                println!("manifest: {} files -> {}", m.files.len(), out.display());
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

fn cmd_manifest_verify(dir: &Path, manifest: &PathBuf, as_json: bool) -> i32 {
    let raw = match fs::read_to_string(manifest) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: cannot read manifest: {e}");
            return 2;
        }
    };
    let m: BackupManifest = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid manifest: {e}");
            return 2;
        }
    };
    let v = m.verify(dir);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        println!(
            "verified: {} | checked: {} | missing: {} | mismatched: {} | extra: {}",
            v.ok,
            v.checked,
            v.missing.len(),
            v.mismatched.len(),
            v.extra.len()
        );
        for x in &v.mismatched {
            println!("mismatch: {x}");
        }
        for x in &v.missing {
            println!("missing: {x}");
        }
    }
    if v.ok {
        0
    } else {
        1
    }
}

fn cmd_android(as_json: bool) -> i32 {
    let (_, count, _) = tool_status("adb", &["devices"]);
    if count == 0 {
        eprintln!("error: no adb device is connected (read-only diagnostics requires one device)");
        return 2;
    }
    let prop = |name: &str| -> String {
        Command::new("adb")
            .args(["shell", "getprop", name])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let props = json!({
        "display_id": prop("ro.build.display.id"),
        "model": prop("ro.product.model"),
        "product": prop("ro.product.name"),
        "security_patch": prop("ro.build.version.security_patch"),
        "boot_completed": prop("sys.boot_completed"),
        "bootloader_locked": prop("ro.boot.flash.locked"),
        "verified_boot_state": prop("ro.boot.verifiedbootstate"),
    });
    let df = Command::new("adb")
        .args(["shell", "df", "-h", "/data"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .last()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    let out = json!({"read_only": true, "build": props, "data_usage": df});
    if as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("read-only Android diagnostics (serial hidden)");
        println!(
            "build: {}",
            out["build"]["display_id"].as_str().unwrap_or("?")
        );
        println!(
            "model: {} / {}",
            out["build"]["model"].as_str().unwrap_or("?"),
            out["build"]["product"].as_str().unwrap_or("?")
        );
        println!(
            "boot_completed: {} | verified_boot: {}",
            out["build"]["boot_completed"].as_str().unwrap_or("?"),
            out["build"]["verified_boot_state"].as_str().unwrap_or("?")
        );
        println!("data: {}", df);
    }
    0
}

fn _unused(_: &RecoveryPlan) {}
