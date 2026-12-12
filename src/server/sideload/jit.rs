// JIT enablement over the same RSD tunnel installs use, so no on-device
// loopback VPN (LocalDevVPN) is needed: the server reaches the phone
// directly at its Tailscale/LAN IP, launches the app suspended, attaches
// debugserver, then detaches — detach leaves CS_DEBUGGED set, which is
// what grants JIT. Same flow as StikDebug/JitStreamer, minus their
// loopback routing, which only existed because they run on the device.
//
// Services are connected manually by advertised RSD port instead of
// `connect_rsd`: these three clients only implement `RsdService` for
// `Box<dyn ReadWrite + 'static>`, which the compiler rejects inside
// leptos server functions ("implementation not general enough").

use std::path::PathBuf;
use tracing::info;

use idevice::{
    cryptexd::{Cryptex1Assets, CryptexInstallRequest, CryptexdClient},
    debug_proxy::{DebugProxyClient, DebugserverCommand},
    dvt::{process_control::ProcessControlClient, remote_server::RemoteServerClient},
    provider::RsdProvider,
    services::lockdown::LockdownClient,
    tcp::handle::AdapterHandle,
    tss::TSSRequest,
    rsd::RsdHandshake,
    ReadWrite,
};

use super::open_cdtunnel_preferring_mdns;

const DDI_FILES: &[&str] = &[
    "BuildManifest.plist",
    "Image.dmg",
    "Image.dmg.trustcache",
    "Image.dmg.cryptex_info",
    "Image.dmg.root_hash",
];
const DDI_BASE_URL: &str =
    "https://github.com/doronz88/DeveloperDiskImage/raw/refs/heads/main/PersonalizedImages/Xcode_iOS_DDI_Cryptex";
const CRYPTEXD_SERVICE: &str = "com.apple.security.cryptexd.remote";
const DDI_IDENTIFIER: &str = "com.apple.MobileAsset.DDI";

fn ddi_dir() -> PathBuf {
    std::env::var("JAS_DDI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("ddi"))
}

async fn ensure_ddi_files() -> anyhow::Result<PathBuf> {
    let dir = ddi_dir();
    tokio::fs::create_dir_all(&dir).await?;
    for name in DDI_FILES {
        let dest = dir.join(name);
        if dest.metadata().map(|m| m.len()).unwrap_or(0) > 0 {
            continue;
        }
        let url = format!("{DDI_BASE_URL}/{name}");
        info!("Downloading DDI file {name} from {url}");
        let status = tokio::process::Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&dest)
            .arg(&url)
            .status()
            .await
            .map_err(|e| anyhow::anyhow!("spawning curl for DDI download: {e}"))?;
        if !status.success() {
            anyhow::bail!("DDI download failed for {name} (curl exit {status})");
        }
    }
    Ok(dir)
}

async fn open_service(
    handle: &mut AdapterHandle,
    handshake: &RsdHandshake,
    name: &str,
) -> anyhow::Result<Box<dyn ReadWrite>> {
    let port = handshake
        .services
        .get(name)
        .map(|s| s.port)
        .ok_or_else(|| anyhow::anyhow!("device does not advertise {name} (DDI not mounted?)"))?;
    handle
        .connect_to_service_port(port)
        .await
        .map_err(|e| anyhow::anyhow!("connect to {name} on port {port} failed: {e:?}"))
}

async fn cryptex_client(
    handle: &mut AdapterHandle,
    handshake: &RsdHandshake,
) -> anyhow::Result<CryptexdClient<Box<dyn ReadWrite>>> {
    let stream = open_service(handle, handshake, CRYPTEXD_SERVICE).await?;
    CryptexdClient::new(stream)
        .await
        .map_err(|e| anyhow::anyhow!("cryptexd handshake failed: {e:?}"))
}

async fn installed_ddi_version(
    handle: &mut AdapterHandle,
    handshake: &RsdHandshake,
) -> anyhow::Result<Option<String>> {
    let client = cryptex_client(handle, handshake).await?;
    let installed = client
        .copy_installed()
        .await
        .map_err(|e| anyhow::anyhow!("cryptexd copy-installed failed: {e:?}"))?;
    Ok(installed
        .into_iter()
        .find(|c| c.identifier == DDI_IDENTIFIER)
        .map(|c| c.version))
}

// The personalization dance `cryptexd::install_ddi` performs, inlined
// because that helper takes an `RsdProvider` + `connect_rsd` (see header).
async fn install_ddi(
    handle: &mut AdapterHandle,
    handshake: &RsdHandshake,
    assets: &Cryptex1Assets,
) -> anyhow::Result<()> {
    let chip = cryptex_client(handle, handshake)
        .await?
        .read_personalization_identifiers()
        .await
        .map_err(|e| anyhow::anyhow!("cryptexd read-personalization-id failed: {e:?}"))?;
    let nonce = cryptex_client(handle, handshake)
        .await?
        .cryptex_nonce(
            assets
                .nonce_domain()
                .map_err(|e| anyhow::anyhow!("DDI assets missing nonce domain: {e:?}"))?,
        )
        .await
        .map_err(|e| anyhow::anyhow!("cryptexd get-nonce failed: {e:?}"))?;

    let mut request = TSSRequest::new();
    request
        .add_cryptex1_tags(&assets.build_identity, &chip, &nonce)
        .map_err(|e| anyhow::anyhow!("TSS request build failed: {e:?}"))?;
    let response = request
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("TSS request failed: {e:?}"))?
        .into_dictionary()
        .ok_or_else(|| anyhow::anyhow!("TSS response has no dictionary"))?;
    let im4m = response
        .get("Cryptex1,Ticket")
        .or_else(|| response.get("ApImg4Ticket"))
        .and_then(|v| v.as_data())
        .ok_or_else(|| anyhow::anyhow!("TSS response missing Cryptex1,Ticket"))?
        .to_vec();

    cryptex_client(handle, handshake)
        .await?
        .install(CryptexInstallRequest::new(
            assets.image.clone(),
            assets.trustcache.clone(),
            im4m,
            assets.info.clone(),
            assets.volumehash.clone(),
            assets
                .cryptex1_properties()
                .map_err(|e| anyhow::anyhow!("DDI cryptex1 properties failed: {e:?}"))?,
        ))
        .await
        .map_err(|e| anyhow::anyhow!("cryptexd install failed: {e:?}"))?;
    Ok(())
}

async fn open_and_version(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
) -> anyhow::Result<(AdapterHandle, RsdHandshake, String)> {
    let (mut handle, mut handshake) =
        open_cdtunnel_preferring_mdns(device_ip, mdns_ip, pairing_bytes).await?;

    let mut lockdown = handshake
        .connect::<LockdownClient>(&mut handle)
        .await
        .map_err(|e| anyhow::anyhow!("Lockdown connect failed: {e:?}"))?;
    let version = lockdown
        .get_value(Some("ProductVersion"), None::<&str>)
        .await
        .map(|v| v.as_string().unwrap_or("?").to_string())
        .unwrap_or_else(|_| "?".into());
    drop(lockdown);
    info!("JIT: device at {device_ip} is iOS {version}");
    Ok((handle, handshake, version))
}

async fn ensure_ddi_mounted(handle: &mut AdapterHandle, handshake: &RsdHandshake) -> anyhow::Result<()> {
    match installed_ddi_version(handle, handshake).await? {
        Some(v) => info!("JIT: DDI already mounted ({v})"),
        None => {
            info!("JIT: no DDI mounted, installing cryptex DDI");
            let dir = ensure_ddi_files().await?;
            let assets = Cryptex1Assets::load(&dir)
                .await
                .map_err(|e| anyhow::anyhow!("DDI assets in {} unusable: {e:?}", dir.display()))?;
            install_ddi(handle, handshake, &assets).await?;
            info!(
                "JIT: DDI installed ({})",
                installed_ddi_version(handle, handshake)
                    .await?
                    .unwrap_or_else(|| "unknown version".into())
            );
        }
    }
    Ok(())
}

/// How long the universal-protocol serve loop runs before detaching the
/// app itself (a well-behaved app sends detach first).
const SERVE_TIMEOUT_SECS: u64 = 120;

async fn attach_debugger(
    handle: &mut AdapterHandle,
    handshake: &RsdHandshake,
    pid: u64,
    serve: bool,
    serve_timeout_secs: u64,
) -> anyhow::Result<()> {
    let dp_stream =
        open_service(handle, handshake, "com.apple.internal.dt.remote.debugproxy").await?;
    let mut debug_proxy = DebugProxyClient::new(dp_stream);
    debug_proxy
        .send_ack()
        .await
        .map_err(|e| anyhow::anyhow!("debugserver ack 1 failed: {e:?}"))?;
    debug_proxy
        .send_ack()
        .await
        .map_err(|e| anyhow::anyhow!("debugserver ack 2 failed: {e:?}"))?;
    match debug_proxy
        .send_command(DebugserverCommand::new("QStartNoAckMode".to_string(), vec![]))
        .await
    {
        Ok(r) => info!("JIT: QStartNoAckMode -> {r:?}"),
        Err(e) => tracing::warn!("JIT: QStartNoAckMode failed (non-fatal): {e:?}"),
    }
    debug_proxy.set_ack_mode(false);

    // The pid goes in the command name: send_command hex-encodes argv, and
    // the wire format wants the pid as literal hex text after "vAttach;".
    let attach = format!("vAttach;{pid:x}");
    let resp = debug_proxy
        .send_command(DebugserverCommand::new(attach, vec![]))
        .await
        .map_err(|e| anyhow::anyhow!("vAttach failed: {e:?}"))?;
    info!("JIT: vAttach response {resp:?}");
    let attached =
        resp.as_deref()
            .is_some_and(|r| r == "OK" || ((r.starts_with('S') || r.starts_with('T')) && r.len() >= 3));
    if !attached {
        anyhow::bail!(
            "debugserver refused attach (response {resp:?}); app likely lacks get-task-allow or DDI is not really mounted"
        );
    }

    if serve {
        let timeout = std::time::Duration::from_secs(serve_timeout_secs.clamp(1, 3600));
        match serve_universal(&mut debug_proxy, std::time::Instant::now() + timeout).await {
            Ok(outcome) => info!("JIT: serve loop finished: {outcome}"),
            Err(e) => tracing::warn!("JIT: serve loop failed (detaching best-effort): {e:#}"),
        }
        // serve_universal already sent D on the detach command; on timeout,
        // app exit or error the app may still be attached, so try once more.
        // A second D on an already-detached process just errors, ignored.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            debug_proxy.send_command(DebugserverCommand::new("D".to_string(), vec![])),
        )
        .await;
        return Ok(());
    }

    let detach = debug_proxy
        .send_command(DebugserverCommand::new("D".to_string(), vec![]))
        .await
        .map_err(|e| anyhow::anyhow!("detach failed: {e:?}"))?;
    info!("JIT: detach response {detach:?}");
    Ok(())
}

// --- universal trap-servicing (brk #0xf00d / legacy brk #0x69 / #0x68) ---
// Port of the universal.js protocol (StikJIT/LiveContainer) and BariStore's
// Python servicer to this attach path: TXM devices (iOS 26+) only grant JIT
// pages to apps whose traps a debugger answers, so instead of detaching at
// once we stay attached and service the app until it asks to detach
// (x16 = 0), exits, or the deadline passes.

type Dp = DebugProxyClient<Box<dyn ReadWrite>>;

const BRK_UNIVERSAL: u32 = 0xF00D;
const BRK_LEGACY: u32 = 0x69;
const BRK_SCRIPT: u32 = 0x68;

/// A register out of a stop reply ("T05thread:1f00;00:<le hex>;…"). Register
/// numbers are the x-reg index for x0..x30, 0x20 (32) is pc, in hex.
fn stop_register(stop: &str, number: &str) -> Option<u64> {
    let key = format!("{number}:");
    let at = if stop.starts_with(&key) {
        key.len()
    } else {
        stop.find(&format!(";{key}"))? + 1 + key.len()
    };
    let hex = stop.get(at..at + 16)?;
    let bytes = (0..8).map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn stop_thread(stop: &str) -> Option<&str> {
    let at = stop.find("thread:")? + "thread:".len();
    stop.get(at..)?.split(';').next().filter(|s| !s.is_empty())
}

/// The signal byte of a T/S stop reply, as the two hex digits after T.
fn stop_signal(stop: &str) -> Option<&str> {
    let b = stop.as_bytes();
    if b.len() >= 3 && (b[0] == b'T' || b[0] == b'S') {
        stop.get(1..3)
    } else {
        None
    }
}

fn le_hex(v: u64) -> String {
    v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// The `brk` immediate of an AArch64 instruction word, if it is a brk.
fn brk_immediate(insn: u32) -> Option<u32> {
    if insn & 0xFFE0_001F == 0xD420_0000 {
        Some((insn >> 5) & 0xFFFF)
    } else {
        None
    }
}

/// One framed `M<addr>,1:69` packet. The address is always 16 hex digits:
/// the 9-digit form StikJIT shipped truncated addresses above 0xFFFFFFFFF
/// (Henge's stikjit-high-address.patch widens it the same way).
fn prepare_packet(addr: u64) -> String {
    let body = format!("M{addr:016x},1:69");
    let sum = body.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    format!("${body}#{sum:02x}")
}

async fn serve_cmd(dp: &mut Dp, packet: &str, deadline: std::time::Instant) -> anyhow::Result<Option<String>> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        anyhow::bail!("serve deadline passed");
    }
    // On timeout the future is dropped mid-packet; the reply stream is then
    // desynced, which is fine: the caller abandons the session from here.
    tokio::time::timeout(left, dp.send_command(DebugserverCommand::new(packet.to_string(), vec![])))
        .await
        .map_err(|_| anyhow::anyhow!("serve deadline passed during {packet:?}"))?
        .map_err(|e| anyhow::anyhow!("{packet:?} failed: {e:?}"))
}

/// Writes 0x69 to the first byte of every 16 KiB page in the region (128
/// packets per flush, like StikJIT's prepare_memory_region).
async fn prepare_region(dp: &mut Dp, start: u64, size: u64, deadline: std::time::Instant) -> anyhow::Result<()> {
    const PAGE: u64 = 16 * 1024;
    const BATCH: u64 = 128;
    let pages = size.div_ceil(PAGE);
    let mut next = 0;
    while next < pages {
        let batch = BATCH.min(pages - next);
        let mut wire = String::new();
        for p in next..next + batch {
            wire.push_str(&prepare_packet(start + p * PAGE));
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            anyhow::bail!("serve deadline passed during prepare_region");
        }
        tokio::time::timeout(left, dp.send_raw(wire.as_bytes()))
            .await
            .map_err(|_| anyhow::anyhow!("serve deadline passed during prepare_region"))?
            .map_err(|e| anyhow::anyhow!("prepare_region write failed: {e:?}"))?;
        for _ in 0..batch {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let resp = tokio::time::timeout(left, dp.read_response())
                .await
                .map_err(|_| anyhow::anyhow!("serve deadline passed during prepare_region"))?
                .map_err(|e| anyhow::anyhow!("prepare_region read failed: {e:?}"))?;
            if !matches!(resp.as_deref(), Some("OK")) {
                tracing::warn!("JIT: prepare_region packet answered {resp:?}");
            }
        }
        next += batch;
    }
    Ok(())
}

/// Answers the app's universal/legacy JIT traps until it detaches itself,
/// exits, or the deadline passes. Returns how it ended.
async fn serve_universal(dp: &mut Dp, deadline: std::time::Instant) -> anyhow::Result<String> {
    let mut stop = serve_cmd(dp, "c", deadline).await?.unwrap_or_default();
    loop {
        if stop.starts_with('W') || stop.starts_with('X') {
            return Ok("app exited".into());
        }
        let (Some(tid), Some(pc)) = (stop_thread(&stop), stop_register(&stop, "20")) else {
            // No thread/pc to act on (bare signal stop): just run it again.
            // The deadline bounds a stop that keeps coming back like this.
            stop = serve_cmd(dp, "c", deadline).await?.unwrap_or_default();
            continue;
        };
        let tid = tid.to_string();
        let word = serve_cmd(dp, &format!("m{pc:x},4"), deadline).await?.unwrap_or_default();
        let insn = word
            .get(..8)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .map(u32::from_le)
            .unwrap_or(0);
        let Some(imm) = brk_immediate(insn).filter(|&i| matches!(i, BRK_UNIVERSAL | BRK_LEGACY | BRK_SCRIPT)) else {
            // Not a JIT trap: hand the stop's own signal back to the app.
            let cont = match stop_signal(&stop) {
                Some(sig) => format!("vCont;S{sig}:{tid}"),
                None => "c".to_string(),
            };
            stop = serve_cmd(dp, &cont, deadline).await?.unwrap_or_default();
            continue;
        };

        let x0 = stop_register(&stop, "00").unwrap_or(0);
        let x1 = stop_register(&stop, "01").unwrap_or(0);
        let x16 = stop_register(&stop, "10").unwrap_or(0);
        serve_cmd(dp, &format!("P20={};thread:{tid};", le_hex(pc + 4)), deadline).await?;

        match imm {
            BRK_UNIVERSAL => match x16 {
                0 => {
                    serve_cmd(dp, "D", deadline).await?;
                    return Ok("app asked to detach (brk #0xf00d x16=0)".into());
                }
                1 => {
                    if x0 == 0 && x1 == 0 {
                        info!("JIT: prepare_region(0, 0) ignored");
                    } else {
                        let mut page = x0;
                        if page == 0 {
                            let resp = serve_cmd(dp, &format!("_M{x1:x},rx"), deadline)
                                .await?
                                .unwrap_or_default();
                            match u64::from_str_radix(resp.trim(), 16) {
                                Ok(p) => page = p,
                                Err(_) => tracing::warn!("JIT: _M{x1:x},rx answered {resp:?}, skipping prepare"),
                            }
                        }
                        if page != 0 {
                            prepare_region(dp, page, x1, deadline).await?;
                            serve_cmd(dp, &format!("P0={};thread:{tid};", le_hex(page)), deadline).await?;
                            info!("JIT: region ready at {page:#x} ({x1} bytes)");
                        }
                    }
                }
                // Eval-script channel: running the app's JS (it can redefine
                // these handlers) needs the StikJIT script engine; skipped.
                2 => tracing::warn!("JIT: x16=2 eval-script request (x0={x0:#x}, x1={x1}) unsupported, skipping"),
                other => tracing::warn!("JIT: unknown brk #0xf00d command x16={other}"),
            },
            // Universal.js answers legacy 0x69 with an error return and lets
            // the app migrate / install its own handler; it does not prepare.
            BRK_LEGACY => {
                serve_cmd(dp, &format!("P0=E0000069;thread:{tid};"), deadline).await?;
                tracing::warn!("JIT: legacy brk #0x69 answered 0xE0000069 (x0={x0:#x}, x1={x1})");
            }
            _ => tracing::warn!("JIT: brk #0x68 eval-script request (x0={x0:#x}, x1={x1}) unsupported, skipping"),
        }
        stop = serve_cmd(dp, "c", deadline).await?.unwrap_or_default();
    }
}

/// Launch `bundle_id` suspended and attach+detach debugserver so JIT is
/// enabled for the fresh process. Returns (message, pid).
pub async fn enable_jit(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    bundle_id: &str,
) -> anyhow::Result<String> {
    let (pid, _msg) = enable_jit_pid(device_ip, mdns_ip, pairing_bytes, bundle_id).await?;
    Ok(format!(
        "JIT enabled for {bundle_id} (pid {pid}): debugserver attached and detached"
    ))
}

pub async fn enable_jit_pid(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    bundle_id: &str,
) -> anyhow::Result<(u64, String)> {
    enable_jit_pid_serve(device_ip, mdns_ip, pairing_bytes, bundle_id, false, SERVE_TIMEOUT_SECS).await
}

pub async fn enable_jit_pid_serve(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    bundle_id: &str,
    serve: bool,
    serve_timeout_secs: u64,
) -> anyhow::Result<(u64, String)> {
    let (mut handle, handshake, version) =
        open_and_version(device_ip, mdns_ip, pairing_bytes).await?;
    ensure_ddi_mounted(&mut handle, &handshake).await?;

    info!("JIT: connecting dtservicehub");
    let rs_stream =
        open_service(&mut handle, &handshake, "com.apple.instruments.dtservicehub").await?;
    let mut remote_server = RemoteServerClient::new(rs_stream);
    info!("JIT: creating ProcessControl channel");
    let mut process_control = ProcessControlClient::new(&mut remote_server)
        .await
        .map_err(|e| anyhow::anyhow!("ProcessControl connect failed: {e:?}"))?;
    info!("JIT: launching {bundle_id} suspended (kill_existing=true)");
    // kill_existing: a bundle-mode caller (LiveContainer) is usually the
    // running process itself, mid-request to us. Launching it suspended
    // with kill_existing=false hangs/black-screens it; killing and
    // relaunching suspended is what SideJITServer/minimuxer do.
    let pid = process_control
        .launch_app(bundle_id.to_string(), None, None, true, true)
        .await
        .map_err(|e| anyhow::anyhow!("Launch of {bundle_id} suspended failed: {e:?}"))?;
    info!("JIT: {bundle_id} launched suspended, pid {pid}");
    if let Err(e) = process_control.disable_memory_limit(pid).await {
        tracing::warn!("JIT: disable_memory_limit failed (non-fatal): {e:?}");
    }
    drop(process_control);
    drop(remote_server);

    attach_debugger(&mut handle, &handshake, pid, serve, serve_timeout_secs).await?;
    Ok((
        pid,
        format!("JIT enabled for {bundle_id} (pid {pid}) on iOS {version}"),
    ))
}

/// Attach+detach debugserver on an already-running process (no launch).
/// This is the mode LiveContainer uses when the guest app is already up:
/// it asks JAS to JIT its own (LiveContainer's) pid.
pub async fn attach_jit_pid(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    pid: u64,
) -> anyhow::Result<String> {
    attach_jit_pid_serve(device_ip, mdns_ip, pairing_bytes, pid, false, SERVE_TIMEOUT_SECS).await
}

pub async fn attach_jit_pid_serve(
    device_ip: &str,
    mdns_ip: Option<&str>,
    pairing_bytes: &[u8],
    pid: u64,
    serve: bool,
    serve_timeout_secs: u64,
) -> anyhow::Result<String> {
    let (mut handle, handshake, version) =
        open_and_version(device_ip, mdns_ip, pairing_bytes).await?;
    ensure_ddi_mounted(&mut handle, &handshake).await?;
    attach_debugger(&mut handle, &handshake, pid, serve, serve_timeout_secs).await?;
    Ok(format!(
        "JIT enabled for pid {pid} on iOS {version}: debugserver attached and detached"
    ))
}

// --- HTTP API for on-device clients (LiveContainer "JAS" JIT enabler) ---
// POST /api/jit {"bundle_id": "...", "pid": 12345, "udid": "..."}
// pid > 0 / present -> attach-only; otherwise launch bundle_id suspended.
// `udid` picks the device; without it the request only works when exactly
// one device is registered. No auth: the portal itself has none, and JAS
// is bound to the tailnet/LAN interface only.

use axum::{
    extract::{Extension, Query},
    http::StatusCode,
    response::{Html, IntoResponse},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::server::{db, state::AppState};

#[derive(Deserialize)]
pub struct JitApiRequest {
    pub bundle_id: Option<String>,
    pub pid: Option<u64>,
    pub udid: Option<String>,
    /// Stay attached and service universal-protocol traps (iOS 26+/TXM)
    /// instead of the default attach+detach. Absent/false keeps the
    /// existing LiveContainer enabler behaviour unchanged.
    pub serve: Option<bool>,
    /// Serve-loop deadline in seconds (default 120, clamped 1..=3600).
    pub serve_timeout_secs: Option<u64>,
}

#[derive(Serialize)]
pub struct JitApiResponse {
    pub ok: bool,
    pub message: String,
    pub pid: Option<u64>,
}

async fn run_jit_request(state: &AppState, req: &JitApiRequest) -> JitApiResponse {
    let fail = |message: String| JitApiResponse {
        ok: false,
        message,
        pid: None,
    };

    let devices = match db::list_devices(&state.db).await {
        Ok(d) => d,
        Err(e) => return fail(format!("db error: {e}")),
    };
    let device = match req.udid.as_deref() {
        Some(udid) => devices.into_iter().find(|d| d.udid == udid),
        None if devices.len() == 1 => devices.into_iter().next(),
        None => None,
    };
    let Some(device) = device else {
        return fail(
            "no matching device: register one in JAS, or pass udid when several are registered"
                .into(),
        );
    };

    let pairing_bytes = match state.crypto.decrypt(&device.pairing_blob) {
        Ok(b) => b,
        Err(_) => return fail("failed to decrypt pairing".into()),
    };

    let serve = req.serve.unwrap_or(false);
    let serve_timeout = req.serve_timeout_secs.unwrap_or(SERVE_TIMEOUT_SECS);
    let run = async {
        match req.pid {
            Some(pid) if pid > 0 => {
                attach_jit_pid_serve(
                    &device.ip,
                    device.mdns_ip.as_deref(),
                    &pairing_bytes,
                    pid,
                    serve,
                    serve_timeout,
                )
                .await
                .map(|m| (pid, m))
            }
            _ => match req.bundle_id.as_deref() {
                Some(bundle_id) if !bundle_id.is_empty() => {
                    enable_jit_pid_serve(
                        &device.ip,
                        device.mdns_ip.as_deref(),
                        &pairing_bytes,
                        bundle_id,
                        serve,
                        serve_timeout,
                    )
                    .await
                }
                _ => Err(anyhow::anyhow!("request needs pid > 0 or a bundle_id")),
            },
        }
    };

    match run.await {
        Ok((pid, message)) => JitApiResponse {
            ok: true,
            message,
            pid: Some(pid),
        },
        Err(e) => fail(format!("{e}")),
    }
}

pub async fn jit_api_handler(
    Extension(state): Extension<AppState>,
    Json(req): Json<JitApiRequest>,
) -> impl IntoResponse {
    let resp = run_jit_request(&state, &req).await;
    let status = if resp.ok {
        StatusCode::OK
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, Json(resp))
}

/// Browser-flow variant (GET ?bundle_id=…&udid=…): LiveContainer opens this
/// in the default browser, which backgrounds LiveContainer itself — the
/// same mechanic StikDebug/JitStreamer-EB use. Asking JAS to relaunch the
/// bundle from a foreground LiveContainer that is blocked awaiting our
/// POST response hangs the launch; from the browser it does not.
pub async fn jit_api_handler_get(
    Extension(state): Extension<AppState>,
    Query(req): Query<JitApiRequest>,
) -> impl IntoResponse {
    let resp = run_jit_request(&state, &req).await;
    let status = if resp.ok {
        StatusCode::OK
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let title = if resp.ok { "JIT enabled" } else { "JIT failed" };
    let pid_text = resp.pid.map(|p| p.to_string()).unwrap_or_default();
    let html = format!(
        "<!doctype html><title>{title}</title><body style=\"font-family:system-ui;padding:2rem\">\
         <h1>{title}</h1><p>{message} (pid {pid})</p>\
         <p><a href=\"livecontainer://\">Return to LiveContainer</a></p></body>",
        title = title,
        message = resp.message.replace('<', "&lt;"),
        pid = pid_text,
    );
    (status, Html(html))
}

// Temporary diagnostic endpoint: JITTester POSTs its self-connectivity
// results here so they can be read off the server. Remove after use.
pub async fn diag_api_handler(req: axum::extract::Request) -> impl IntoResponse {
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&body).to_string();
    let _ = tokio::fs::write("diag-last.txt", &text).await;
    tracing::info!("diag received:\n{text}");
    Json(serde_json::json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    // a T-stop as debugserver sends it: regs are little-endian hex, 20 = pc
    const STOP: &str = "T05thread:1f00;00:0011000000000000;01:0000010000000000;02:3412000000000000;10:0100000000000000;20:0400100000000000;";

    #[test]
    fn parses_stop_reply() {
        assert_eq!(stop_thread(STOP), Some("1f00"));
        assert_eq!(stop_signal(STOP), Some("05"));
        assert_eq!(stop_register(STOP, "00"), Some(0x1100));
        assert_eq!(stop_register(STOP, "01"), Some(0x10000));
        assert_eq!(stop_register(STOP, "02"), Some(0x1234));
        assert_eq!(stop_register(STOP, "10"), Some(1));
        assert_eq!(stop_register(STOP, "20"), Some(0x100004));
        assert_eq!(stop_register(STOP, "2a"), None);
        assert_eq!(stop_thread("T05;"), None);
        assert_eq!(stop_signal("W00"), None);
    }

    #[test]
    fn decodes_brk_immediates() {
        let brk = |imm: u32| 0xD420_0000 | (imm << 5);
        assert_eq!(brk_immediate(brk(0xF00D)), Some(0xF00D));
        assert_eq!(brk_immediate(brk(0x69)), Some(0x69));
        assert_eq!(brk_immediate(brk(0x68)), Some(0x68));
        assert_eq!(brk_immediate(0xD503_201F), None); // nop
        assert_eq!(brk_immediate(0), None);
    }

    #[test]
    fn prepare_packet_uses_16_digit_address() {
        // 0x123456789ab > 0xFFFFFFFFF: the old 9-digit form truncated this
        let body = "M00000123456789ab,1:69";
        let sum = body.bytes().fold(0u8, |a, b| a.wrapping_add(b));
        assert_eq!(prepare_packet(0x123456789ab), format!("${body}#{sum:02x}"));
        assert_eq!(le_hex(0x100004), "0400100000000000");
    }
}
