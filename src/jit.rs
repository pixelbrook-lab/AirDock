//! 原生 iPadOS / iOS 远程 TXM JIT 引擎（零 JS 引擎、零外部脚本、零 AGPL 代码）。
//!
//! 严格基于公开 GDB Remote Serial Protocol、ARMv8 `brk #0xf00d` 约定与 `idevice` (MIT) 接口独立实现：
//! 1. 复用现有 `rp-pairing.plist` 与局域网/WireGuard 多路径隧道；
//! 2. 按系统版本自动选择 DDI 挂载路径：`>= 26.4`（含 iPadOS 27.0）走 `cryptexd`，`< 26.4` 走 `mobile_image_mounter`；
//! 3. 启动后台 `HeartbeatClient` 保活，经 DVT `ProcessControlClient` 挂起拉起目标应用并可选解除内存上限；
//! 4. 经 `DebugProxyClient` 协商 `QStartNoAckMode`，拦截 `brk #0xf00d` (`0xd43e01a0`)：
//!    - `x16 == 1`（PrepareRegion）：40-bit 地址掩码 + 16 KiB 页步进 + 变长小写 hex 128 包/批流水线写页 + 回写 `x0`；
//!    - `x16 == 0`（Detach）：推进 `pc` 后立即 `D` 分离调试器，归还原生运行态并停止心跳任务。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use idevice::{
    RsdService,
    cryptexd::{self, Cryptex1Assets},
    debug_proxy::{DebugProxyClient, DebugserverCommand},
    dvt::{process_control::ProcessControlClient, remote_server::RemoteServerClient},
    heartbeat::HeartbeatClient,
    mobile_image_mounter::ImageMounter,
};
use serde::Serialize;

use crate::config::atomic_write_private;
use crate::phone::{self, ConnectOptions, PhoneLink, dbg};
use crate::queue::version_tuple;
use crate::PAIRING_FILE;

const DVT_RSD_SERVICE: &str = "com.apple.instruments.dtservicehub";
const DEBUGPROXY_RSD_SERVICE: &str = "com.apple.internal.dt.remote.debugproxy";
const CRYPTEXD_RSD_SERVICE: &str = "com.apple.security.cryptexd.remote";

/// ARM64 `brk #0xf00d` 机器码：`0xd420_0000 | (0xf00d << 5) == 0xd43e_01a0`。
const BRK_F00D_INSN: u32 = 0xd43e_01a0;
/// 40-bit 用户态虚拟地址掩码（剥离 ARM64 TBI/PAC 顶部标签位，覆盖全部 iOS 用户空间）。
const ADDR_MASK_40: u64 = 0x0000_00FF_FFFF_FFFF;
/// iOS / iPadOS ARM64 硬件页大小（16 KiB）。
const PAGE_SIZE: u64 = 16 * 1024;
/// 单次 PrepareRegion 允许的最大区域长度（2 GiB 安全护栏）。
const MAX_REGION_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// `QStartNoAckMode` 开启后的单批流水线写内存包数量（128 包 ≈ 2.4 KiB，贴合 jktcp 8192 MSS）。
const WRITE_BATCH: usize = 128;

const CRYPTEX_PAYLOAD_KEYS: [&str; 4] = [
    "Cryptex1,GenericDmg",
    "Cryptex1,GenericTrustCache",
    "Cryptex1,CryptexInfoPlist",
    "Cryptex1,GenericVolume",
];

const DEFAULT_CRYPTEX_DDI_BASE_URL: &str =
    "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/Xcode_iOS_DDI_Cryptex";

#[derive(Debug, Clone)]
pub struct JitLaunchRequest {
    pub bundle_id: String,
    pub phone_override: Option<SocketAddr>,
    pub ddi_dir: PathBuf,
    pub disable_memory_limit: bool,
    pub timeout_secs: u64,
    pub kill_existing: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JitLaunchResult {
    pub bundle_id: String,
    pub device_name: String,
    pub device_os: String,
    pub address: String,
    pub pid: u64,
    pub mode: String,
    pub ddi_mounted_now: bool,
    pub memory_limit_disabled: bool,
    pub regions_prepared: u64,
    pub pages_prepared: u64,
    pub detached: bool,
    pub elapsed_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DdiFetchResult {
    pub target_dir: String,
    pub files: usize,
    pub total_bytes: u64,
}

pub fn validate_bundle_id(bundle_id: &str) -> Result<(), String> {
    let b = bundle_id.trim();
    if b.is_empty()
        || b.len() > 255
        || !b
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    {
        return Err("无效的应用 Bundle ID".into());
    }
    Ok(())
}

/// 查找本地已缓存的 Cryptex1 DDI `Restore` 目录（含 `BuildManifest.plist` 及 4 个 payload）。
pub fn locate_cryptex_dir(ddi_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        ddi_dir.join("cryptex"),
        ddi_dir.join("Xcode_iOS_DDI_Cryptex").join("Restore"),
        ddi_dir.join("Restore"),
        ddi_dir.to_path_buf(),
    ];
    for dir in candidates {
        let manifest_path = dir.join("BuildManifest.plist");
        if !manifest_path.is_file() {
            continue;
        }
        if let Ok(paths) = manifest_payload_paths(&manifest_path) {
            if paths.iter().all(|rel| dir.join(rel).is_file()) {
                return Some(dir);
            }
        }
    }
    None
}

pub fn is_cryptex_ddi_ready(ddi_dir: &Path) -> bool {
    locate_cryptex_dir(ddi_dir).is_some()
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains(':') {
        return false;
    }
    Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

fn manifest_payload_paths(manifest_path: &Path) -> Result<Vec<String>, String> {
    let raw = std::fs::read(manifest_path).map_err(|e| format!("读取 BuildManifest.plist 失败: {e}"))?;
    manifest_payload_paths_from_bytes(&raw)
}

fn manifest_payload_paths_from_bytes(raw: &[u8]) -> Result<Vec<String>, String> {
    let manifest: plist::Dictionary =
        plist::from_bytes(raw).map_err(|e| format!("解析 BuildManifest.plist 失败: {e}"))?;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(plist::Value::as_array)
        .ok_or("BuildManifest.plist 缺少 BuildIdentities")?;

    let mut chosen = None;
    for ident in identities {
        let Some(dict) = ident.as_dictionary() else {
            continue;
        };
        let Some(m) = dict.get("Manifest").and_then(plist::Value::as_dictionary) else {
            continue;
        };
        if CRYPTEX_PAYLOAD_KEYS.iter().all(|k| m.contains_key(*k)) {
            chosen = Some(m);
            break;
        }
    }
    let m = chosen.ok_or("BuildManifest.plist 未找到 Cryptex1 DDI 构建描述")?;
    let mut out = Vec::with_capacity(CRYPTEX_PAYLOAD_KEYS.len());
    for key in CRYPTEX_PAYLOAD_KEYS {
        let rel = m
            .get(key)
            .and_then(plist::Value::as_dictionary)
            .and_then(|e| e.get("Info"))
            .and_then(plist::Value::as_dictionary)
            .and_then(|i| i.get("Path"))
            .and_then(plist::Value::as_string)
            .ok_or_else(|| format!("BuildManifest.plist 缺少 {key} 路径"))?;
        if !is_safe_rel_path(rel) {
            return Err(format!("BuildManifest.plist 包含非法路径: {rel}"));
        }
        out.push(rel.to_string());
    }
    Ok(out)
}

/// 从公开源 `doronz88/DeveloperDiskImage` 自动拉取约 17.2 MiB 的 `Xcode_iOS_DDI_Cryptex`（支持环境变量覆盖源 URL）。
pub async fn fetch_cryptex_ddi(ddi_dir: &Path) -> Result<DdiFetchResult, String> {
    let base_url = crate::env::var("DDI_BASE_URL")
        .unwrap_or_else(|| DEFAULT_CRYPTEX_DDI_BASE_URL.to_string());
    let base = base_url.trim_end_matches('/');
    let target_dir = ddi_dir.join("cryptex");
    std::fs::create_dir_all(&target_dir)
        .map_err(|e| format!("创建 DDI 缓存目录 {} 失败: {e}", target_dir.display()))?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("AirDock/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let manifest_url = format!("{base}/BuildManifest.plist");
    let manifest_bytes = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|e| format!("下载 BuildManifest.plist 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("BuildManifest.plist 返回错误状态: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 BuildManifest.plist 响应失败: {e}"))?;

    let rel_paths = manifest_payload_paths_from_bytes(&manifest_bytes)?;
    let mut total_bytes = manifest_bytes.len() as u64;
    let mut files = 1usize;

    for rel in &rel_paths {
        let url = format!("{base}/{rel}");
        let payload = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("下载 DDI 文件 {rel} 失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("DDI 文件 {rel} 返回错误状态: {e}"))?
            .bytes()
            .await
            .map_err(|e| format!("读取 DDI 文件 {rel} 失败: {e}"))?;
        if payload.is_empty() {
            return Err(format!("下载的 DDI 文件 {rel} 为空"));
        }
        let dest = target_dir.join(rel);
        atomic_write_private(&dest, &payload)?;
        total_bytes += payload.len() as u64;
        files += 1;
    }

    // 全部载荷就绪后再写入 BuildManifest.plist，确保目录完整性原子生效
    atomic_write_private(&target_dir.join("BuildManifest.plist"), &manifest_bytes)?;
    Ok(DdiFetchResult {
        target_dir: target_dir.to_string_lossy().into_owned(),
        files,
        total_bytes,
    })
}

fn prop(link: &PhoneLink, key: &str) -> String {
    link.hs
        .properties
        .get(key)
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string()
}

fn device_os_version(link: &PhoneLink) -> String {
    let pv = prop(link, "ProductVersion");
    if !pv.is_empty() {
        pv
    } else {
        prop(link, "OSVersion")
    }
}

fn should_use_cryptex_ddi(os_ver: &str, has_cryptexd_service: bool) -> bool {
    if has_cryptexd_service {
        return true;
    }
    version_tuple(os_ver).unwrap_or((0, 0, 0)) >= (26, 4, 0)
}

fn has_jit_services(link: &PhoneLink) -> bool {
    link.hs.services.contains_key(DVT_RSD_SERVICE)
        && link.hs.services.contains_key(DEBUGPROXY_RSD_SERVICE)
}

async fn connect_first_target(
    phone_override: Option<SocketAddr>,
    targets: Vec<(SocketAddr, ConnectOptions)>,
) -> Result<(SocketAddr, ConnectOptions, PhoneLink), String> {
    if let Some(explicit) = phone_override {
        let opts = targets
            .first()
            .map(|(_, o)| o.clone())
            .unwrap_or_else(ConnectOptions::from_env);
        let link = tokio::time::timeout(
            Duration::from_secs(12),
            phone::connect_with(explicit, PAIRING_FILE, &opts),
        )
        .await
        .map_err(|_| format!("连接设备 {explicit} 超时"))??;
        return Ok((explicit, opts, link));
    }

    let mut last_err = String::new();
    for (addr, opts) in &targets {
        match tokio::time::timeout(
            Duration::from_secs(8),
            phone::connect_with(*addr, PAIRING_FILE, opts),
        )
        .await
        {
            Ok(Ok(link)) => {
                if let Some(expected) = opts.expected_udid.as_deref() {
                    let actual = prop(&link, "UniqueDeviceID");
                    if !expected.is_empty() && !actual.is_empty() && expected != actual {
                        last_err = format!("地址 {addr} 响应的设备 UDID 不匹配");
                        continue;
                    }
                }
                return Ok((*addr, opts.clone(), link));
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = format!("连接 {addr} 超时"),
        }
    }

    if !targets.is_empty() {
        return Err(format!(
            "无法连接目标 iOS 设备（已尝试 {} 个地址；请确认设备已解锁并连入家中 Wi-Fi 或 WireGuard）：{last_err}",
            targets.len()
        ));
    }

    let opts = ConnectOptions::from_env();
    let (addr, link) = phone::connect_auto_with(None, PAIRING_FILE, &opts, |_: &str| {}).await?;
    Ok((addr, opts, link))
}

/// 若设备尚未暴露 `dtservicehub` / `debugproxy`，自动按系统版本挂载 DDI 并重建隧道获取新 RSD 服务表。
async fn ensure_ddi_and_services(
    addr: SocketAddr,
    opts: ConnectOptions,
    mut link: PhoneLink,
    ddi_dir: PathBuf,
) -> Result<(PhoneLink, bool), String> {
    if has_jit_services(&link) {
        return Ok((link, false));
    }

    let os_ver = device_os_version(&link);
    let has_cryptexd = link.hs.services.contains_key(CRYPTEXD_RSD_SERVICE);
    let mut mounted_now = false;

    if should_use_cryptex_ddi(&os_ver, has_cryptexd) {
        let already = cryptexd::installed_ddi(&mut link.adapter, &mut link.hs)
            .await
            .map_err(|e| format!("查询设备 Cryptex DDI 状态失败: {e:?}"))?;
        if already.is_none() {
            let Some(restore_dir) = locate_cryptex_dir(&ddi_dir) else {
                return Err(format!(
                    "iPadOS/iOS {os_ver} 尚未挂载开发者镜像（Cryptex DDI），且本地目录 {} 缺少镜像文件；请在页面点击「拉取开发者镜像」或执行 `airdock ddi-fetch`。",
                    ddi_dir.join("cryptex").display()
                ));
            };
            let assets = Cryptex1Assets::load(&restore_dir)
                .await
                .map_err(|e| format!("读取本地 Cryptex DDI 失败: {e:?}"))?;
            cryptexd::install_ddi(&mut link.adapter, &mut link.hs, &assets)
                .await
                .map_err(|e| format!("挂载 Cryptex1 DDI 失败（请确认设备已开启开发者模式且网络可访问 Apple TSS）：{e:?}"))?;
            mounted_now = true;
        }
    } else {
        let mut mounter = ImageMounter::connect_rsd(&mut link.adapter, &mut link.hs)
            .await
            .map_err(|e| format!("连接设备镜像挂载服务失败: {e:?}"))?;
        let existing = mounter
            .lookup_image("Personalized")
            .await
            .unwrap_or_default();
        if existing.is_empty() {
            let pdir = [ddi_dir.join("personalized"), ddi_dir.to_path_buf()]
                .into_iter()
                .find(|d| {
                    d.join("Image.dmg").is_file()
                        && d.join("Image.dmg.trustcache").is_file()
                        && d.join("BuildManifest.plist").is_file()
                })
                .ok_or_else(|| {
                    format!(
                        "iOS {os_ver} 尚未挂载 Personalized DDI，且 {} 缺少 Image.dmg / Image.dmg.trustcache / BuildManifest.plist",
                        ddi_dir.join("personalized").display()
                    )
                })?;
            let image = std::fs::read(pdir.join("Image.dmg")).map_err(dbg)?;
            let trustcache = std::fs::read(pdir.join("Image.dmg.trustcache")).map_err(dbg)?;
            let manifest = std::fs::read(pdir.join("BuildManifest.plist")).map_err(dbg)?;
            let ecid = link
                .hs
                .properties
                .get("UniqueChipID")
                .and_then(|v| v.as_unsigned_integer())
                .ok_or("设备 RSD 握手缺少 UniqueChipID，无法个性化签名 DDI")?;
            mounter
                .mount_personalized_rsd(
                    &mut link.adapter,
                    &mut link.hs,
                    image,
                    trustcache,
                    &manifest,
                    None,
                    ecid,
                )
                .await
                .map_err(|e| format!("挂载 Personalized DDI 失败: {e:?}"))?;
            mounted_now = true;
        }
    }

    // DDI 挂载后重新建立隧道与 RSD 握手，刷新新暴露的 dtservicehub 与 debugproxy 端口
    drop(link);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let fresh = tokio::time::timeout(
        Duration::from_secs(12),
        phone::connect_with(addr, PAIRING_FILE, &opts),
    )
    .await
    .map_err(|_| "DDI 挂载后重连设备超时".to_string())??;

    if !has_jit_services(&fresh) {
        return Err(
            "设备尚未开放调试服务（dtservicehub / debugproxy）：请确认 iPad 已开启「隐私与安全性 → 开发者模式」并保持解锁".into(),
        );
    }
    Ok((fresh, mounted_now))
}

/// 端到端远程启动应用并完成 iPadOS 27 TXM JIT 握手与安全分离。
pub async fn launch_and_enable_jit(
    req: JitLaunchRequest,
    targets: Vec<(SocketAddr, ConnectOptions)>,
) -> Result<JitLaunchResult, String> {
    validate_bundle_id(&req.bundle_id)?;
    let started = Instant::now();
    let _device_op = crate::device_lock::acquire()?;

    let (addr, opts, initial_link) = connect_first_target(req.phone_override, targets).await?;
    let (mut link, ddi_mounted_now) =
        ensure_ddi_and_services(addr, opts, initial_link, req.ddi_dir.clone()).await?;

    let device_name = {
        let n = prop(&link, "DeviceName");
        if n.is_empty() {
            prop(&link, "ProductType")
        } else {
            n
        }
    };
    let device_os = device_os_version(&link);

    // 1. 启动后台 HeartbeatClient 保活任务（防远程连接在调试期间休眠断开）
    let hb_handle = match HeartbeatClient::connect_rsd(&mut link.adapter, &mut link.hs).await {
        Ok(mut hb) => Some(tokio::spawn(async move {
            let mut interval = 15u64;
            while let Ok(next_iv) = hb.get_marco(interval.saturating_add(5)).await {
                interval = next_iv.clamp(5, 30);
                if hb.send_polo().await.is_err() {
                    break;
                }
            }
        })),
        Err(_) => None,
    };

    struct HeartbeatGuard(Option<tokio::task::JoinHandle<()>>);
    impl Drop for HeartbeatGuard {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                h.abort();
            }
        }
    }
    let _hb_guard = HeartbeatGuard(hb_handle);

    // 2. DVT 挂起启动目标应用，并按需解除内存限制
    let mut rs_client: RemoteServerClient<Box<dyn idevice::ReadWrite + 'static>> =
        RemoteServerClient::<Box<dyn idevice::ReadWrite + 'static>>::connect_rsd(
            &mut link.adapter,
            &mut link.hs,
        )
        .await
        .map_err(|e| format!("连接 DVT 远程服务失败: {e:?}"))?;
    rs_client
        .read_message(0)
        .await
        .map_err(|e| format!("DVT 能力握手失败: {e:?}"))?;

    let (pid, memory_limit_disabled) = {
        let mut pc = ProcessControlClient::new(&mut rs_client)
            .await
            .map_err(|e| format!("打开 ProcessControl 通道失败: {e:?}"))?;
        let pid = pc
            .launch_app(&req.bundle_id, None, None, true, req.kill_existing)
            .await
            .map_err(|e| {
                format!(
                    "挂起启动应用 {} 失败（请确认应用已安装且设备已解锁）：{e:?}",
                    req.bundle_id
                )
            })?;
        let mem_ok = if req.disable_memory_limit {
            pc.disable_memory_limit(pid).await.is_ok()
        } else {
            false
        };
        (pid, mem_ok)
    };

    // 注意：保留 rs_client 存活直到 debugproxy 完成 attach 与 detach，避免部分系统在 DVT 断开时终止刚拉起的挂起进程
    let mut dp: DebugProxyClient<Box<dyn idevice::ReadWrite + 'static>> =
        DebugProxyClient::<Box<dyn idevice::ReadWrite + 'static>>::connect_rsd(
            &mut link.adapter,
            &mut link.hs,
        )
        .await
        .map_err(|e| format!("连接 debugproxy 调试服务失败: {e:?}"))?;

    let outcome = run_txm_gdb_handshake(&mut dp, pid, Duration::from_secs(req.timeout_secs.clamp(5, 120))).await;
    drop(dp);
    drop(rs_client);

    let outcome = outcome?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let message = match outcome.mode.as_str() {
        "txm_brk_f00d" => format!(
            "已启用远程 TXM JIT（PID {} · 激活 {} 个区域 / {} 页 · {} ms · 已分离调试器）",
            pid, outcome.regions_prepared, outcome.pages_prepared, elapsed_ms
        ),
        _ => format!(
            "已完成远程调试附着与分离（PID {} · {} ms）",
            pid, elapsed_ms
        ),
    };

    Ok(JitLaunchResult {
        bundle_id: req.bundle_id,
        device_name,
        device_os,
        address: addr.to_string(),
        pid,
        mode: outcome.mode,
        ddi_mounted_now,
        memory_limit_disabled,
        regions_prepared: outcome.regions_prepared,
        pages_prepared: outcome.pages_prepared,
        detached: outcome.detached,
        elapsed_ms,
        message,
    })
}

struct HandshakeOutcome {
    mode: String,
    regions_prepared: u64,
    pages_prepared: u64,
    detached: bool,
}

type StaticDebugProxy = DebugProxyClient<Box<dyn idevice::ReadWrite + 'static>>;

async fn send_cmd(dp: &mut StaticDebugProxy, raw_cmd: &str) -> Result<String, String> {
    // 铁律：argv 必须为空，避免 idevice 对参数自动做额外 hex 编码
    dp.send_command(DebugserverCommand::new(raw_cmd.to_string(), vec![]))
        .await
        .map_err(|e| format!("GDB 命令 `{raw_cmd}` 发送失败: {e:?}"))?
        .ok_or_else(|| format!("GDB 命令 `{raw_cmd}` 未收到响应"))
}

async fn safe_detach(dp: &mut StaticDebugProxy) -> bool {
    match tokio::time::timeout(Duration::from_secs(3), send_cmd(dp, "D")).await {
        Ok(Ok(r)) => r == "OK" || r.is_empty(),
        _ => false,
    }
}

async fn read_reg(
    dp: &mut StaticDebugProxy,
    cached: &HashMap<u8, u64>,
    reg: u8,
) -> Result<u64, String> {
    if let Some(&v) = cached.get(&reg) {
        return Ok(v);
    }
    let resp = send_cmd(dp, &format!("p{reg:x}")).await?;
    decode_u64_le_hex(&resp).ok_or_else(|| format!("解析寄存器 p{reg:x} 响应失败: {resp}"))
}

async fn write_reg(dp: &mut StaticDebugProxy, reg: u8, val: u64) -> Result<(), String> {
    let hex_le = encode_u64_le_hex(val);
    let resp = send_cmd(dp, &format!("P{reg:x}={hex_le}")).await?;
    if resp != "OK" {
        return Err(format!("写入寄存器 P{reg:x} 失败: {resp}"));
    }
    Ok(())
}

async fn read_u32_le(dp: &mut StaticDebugProxy, addr: u64) -> Result<u32, String> {
    let resp = send_cmd(dp, &format!("m{:x},4", addr & ADDR_MASK_40)).await?;
    let bytes = hex::decode(resp.trim()).map_err(|_| format!("读取指令内存 0x{addr:x} 响应无效: {resp}"))?;
    if bytes.len() < 4 {
        return Err(format!("读取指令内存 0x{addr:x} 字节不足: {}", bytes.len()));
    }
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// 批量流水线按 16 KiB 页写入 1 字节 `0x69` 触发 TXM 页表 JIT 激活。
async fn prepare_region_pages(dp: &mut StaticDebugProxy, base: u64, len: u64) -> Result<u64, String> {
    let (start_page, pages) = compute_page_range(base, len)?;
    if dp.noack_mode {
        let mut batch = Vec::with_capacity(WRITE_BATCH * 24);
        let mut idx = 0u64;
        while idx < pages {
            batch.clear();
            let end = (idx + WRITE_BATCH as u64).min(pages);
            let count = (end - idx) as usize;
            for p in idx..end {
                let page_addr = start_page + p * PAGE_SIZE;
                append_write_byte_packet(&mut batch, page_addr, 0x69);
            }
            dp.send_raw(&batch)
                .await
                .map_err(|e| format!("批量写入 TXM 页表失败（页偏移 {idx}/{pages}）: {e:?}"))?;
            for k in 0..count {
                let resp = tokio::time::timeout(Duration::from_secs(10), dp.read_response())
                    .await
                    .map_err(|_| format!("等待 TXM 页表写入应答超时（页 {}/{}）", idx + k as u64, pages))?
                    .map_err(|e| format!("读取 TXM 页表写入应答失败: {e:?}"))?
                    .ok_or_else(|| "TXM 页表写入应答为空".to_string())?;
                if resp != "OK" {
                    return Err(format!(
                        "TXM 页表写入 0x{:x} 被拒绝: {resp}",
                        start_page + (idx + k as u64) * PAGE_SIZE
                    ));
                }
            }
            idx = end;
        }
    } else {
        for p in 0..pages {
            let page_addr = start_page + p * PAGE_SIZE;
            let resp = send_cmd(dp, &format!("M{page_addr:x},1:69")).await?;
            if resp != "OK" {
                return Err(format!("写入页 0x{page_addr:x} 失败: {resp}"));
            }
        }
    }
    Ok(pages)
}

async fn run_txm_gdb_handshake(
    dp: &mut StaticDebugProxy,
    pid: u64,
    timeout: Duration,
) -> Result<HandshakeOutcome, String> {
    // 1. 协商 NoAckMode 极大提升批量写页吞吐
    if let Ok(resp) = send_cmd(dp, "QStartNoAckMode").await {
        if resp == "OK" {
            dp.set_ack_mode(false);
        }
    }

    // 2. 附着已挂起的进程
    let attach_resp = send_cmd(dp, &format!("vAttach;{pid:x}")).await?;
    if attach_resp.starts_with('E') {
        return Err(format!("debugserver 附着 PID {pid} 失败: {attach_resp}"));
    }

    let deadline = Instant::now() + timeout;
    let mut regions_prepared = 0u64;
    let mut pages_prepared = 0u64;

    // 3. 恢复运行并循环处理 brk #0xf00d TXM 握手
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let detached = safe_detach(dp).await;
            return Ok(HandshakeOutcome {
                mode: if regions_prepared > 0 {
                    "txm_brk_f00d".into()
                } else {
                    "classic_attach_detach".into()
                },
                regions_prepared,
                pages_prepared,
                detached,
            });
        }

        // 发送继续执行命令 `$c#63`，随后循环吞掉异步 `O...` 控制台输出直到停靠包
        dp.send_raw(b"$c#63")
            .await
            .map_err(|e| format!("发送继续执行命令失败: {e:?}"))?;

        let stop_pkt = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break None;
            }
            match tokio::time::timeout(rem, dp.read_response()).await {
                Ok(Ok(Some(pkt))) if pkt.starts_with('O') => {
                    // 目标应用的标准输出日志包，忽略并继续等待真正停靠事件
                    continue;
                }
                Ok(Ok(Some(pkt))) => break Some(pkt),
                Ok(Ok(None)) => {
                    // 在非期望字节处重试或视为断开
                    continue;
                }
                Ok(Err(e)) => {
                    let _ = safe_detach(dp).await;
                    return Err(format!("读取 debugserver 停靠事件失败: {e:?}"));
                }
                Err(_) => break None,
            }
        };

        let Some(pkt) = stop_pkt else {
            // 超时：若目标应用不走 brk #0xf00d（如传统 JIT），中断并优雅分离
            let _ = dp.send_raw(&[0x03]).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), dp.read_response()).await;
            let detached = safe_detach(dp).await;
            return Ok(HandshakeOutcome {
                mode: if regions_prepared > 0 {
                    "txm_brk_f00d".into()
                } else {
                    "classic_attach_detach".into()
                },
                regions_prepared,
                pages_prepared,
                detached,
            });
        };

        if pkt.starts_with('W') || pkt.starts_with('X') {
            return Err(format!("目标应用在 JIT 握手完成前已退出（{pkt}）"));
        }

        let Some(stop) = parse_stop_reply(&pkt) else {
            continue;
        };

        // 仅在 SIGTRAP (0x05) 时检测 brk #0xf00d
        if stop.signal == 0x05 {
            let pc = match read_reg(dp, &stop.regs, 0x20).await {
                Ok(v) => v,
                Err(e) => {
                    let _ = safe_detach(dp).await;
                    return Err(e);
                }
            };
            let insn = match read_u32_le(dp, pc).await {
                Ok(v) => v,
                Err(e) => {
                    let _ = safe_detach(dp).await;
                    return Err(e);
                }
            };
            if insn == BRK_F00D_INSN {
                let x0 = read_reg(dp, &stop.regs, 0x00).await;
                let x1 = read_reg(dp, &stop.regs, 0x01).await;
                let x16 = read_reg(dp, &stop.regs, 0x10).await;
                let (x0, x1, x16) = match (x0, x1, x16) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                        let _ = safe_detach(dp).await;
                        return Err(e);
                    }
                };

                // 推进 PC 跳过 4 字节 brk #0xf00d 指令
                if let Err(e) = write_reg(dp, 0x20, pc.wrapping_add(4)).await {
                    let _ = safe_detach(dp).await;
                    return Err(e);
                }

                match x16 {
                    0 => {
                        // Detach 握手完成
                        let detached = safe_detach(dp).await;
                        return Ok(HandshakeOutcome {
                            mode: "txm_brk_f00d".into(),
                            regions_prepared,
                            pages_prepared,
                            detached,
                        });
                    }
                    1 => {
                        // PrepareRegion：激活 [x0, x0 + x1) 全部 16 KiB 页
                        let base = x0 & ADDR_MASK_40;
                        let len = x1 & ADDR_MASK_40;
                        let written = match prepare_region_pages(dp, base, len).await {
                            Ok(n) => n,
                            Err(e) => {
                                let _ = safe_detach(dp).await;
                                return Err(e);
                            }
                        };
                        if let Err(e) = write_reg(dp, 0x00, base).await {
                            let _ = safe_detach(dp).await;
                            return Err(e);
                        }
                        regions_prepared += 1;
                        pages_prepared += written;
                        continue;
                    }
                    other => {
                        // 未知扩展 opcode（如动态脚本）：写入 0 并继续，由应用侧决定回退或 detach
                        let _ = write_reg(dp, 0x00, 0).await;
                        tracing::debug!("ignoring unsupported brk #0xf00d opcode x16={other}");
                        continue;
                    }
                }
            }
            // 启动期非 brk #0xf00d 的普通 SIGTRAP，直接继续运行
            continue;
        }

        // SIGSTOP (0x11) / 常见启动信号继续放行；致命异常信号立即分离并报错
        if matches!(stop.signal, 0x04 | 0x06 | 0x0a | 0x0b) {
            let _ = safe_detach(dp).await;
            return Err(format!(
                "目标应用触发异常信号 0x{:02x}，已安全分离调试器",
                stop.signal
            ));
        }
    }
}

pub fn rsp_checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// 构造变长小写 hex 写单字节 GDB RSP 包 `$M<addr>,1:<val>#<ck>`（彻底规避 9 位 36-bit 地址截断）。
pub fn append_write_byte_packet(out: &mut Vec<u8>, addr: u64, byte: u8) {
    use std::io::Write as _;
    let body = format!("M{addr:x},1:{byte:02x}");
    let ck = rsp_checksum(body.as_bytes());
    let _ = write!(out, "${body}#{ck:02x}");
}

pub fn encode_u64_le_hex(val: u64) -> String {
    hex::encode(val.to_le_bytes())
}

pub fn decode_u64_le_hex(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 16 || trimmed.len() % 2 != 0 {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    let mut padded = [0u8; 8];
    padded[..bytes.len()].copy_from_slice(&bytes);
    Some(u64::from_le_bytes(padded))
}

#[derive(Debug, PartialEq, Eq)]
pub struct StopReply {
    pub signal: u8,
    pub regs: HashMap<u8, u64>,
}

pub fn parse_stop_reply(pkt: &str) -> Option<StopReply> {
    if !pkt.starts_with('T') || pkt.len() < 3 {
        return None;
    }
    let signal = u8::from_str_radix(&pkt[1..3], 16).ok()?;
    let mut regs = HashMap::new();
    for pair in pkt[3..].split(';') {
        if let Some((k, v)) = pair.split_once(':') {
            if !k.is_empty() && k.len() <= 2 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                if let (Ok(reg_id), Some(val)) = (u8::from_str_radix(k, 16), decode_u64_le_hex(v)) {
                    regs.insert(reg_id, val);
                }
            }
        }
    }
    Some(StopReply { signal, regs })
}

pub fn compute_page_range(base: u64, len: u64) -> Result<(u64, u64), String> {
    if base == 0 {
        return Err("TXM PrepareRegion 基址为 0".into());
    }
    if len == 0 || len > MAX_REGION_BYTES {
        return Err(format!("TXM PrepareRegion 长度非法: {len} 字节"));
    }
    let start_page = base & !(PAGE_SIZE - 1);
    let end = base
        .checked_add(len)
        .ok_or("TXM PrepareRegion 地址区间溢出")?;
    let pages = (end - start_page).div_ceil(PAGE_SIZE);
    Ok((start_page, pages))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsp_write_packet_preserves_full_40bit_address() {
        let mut buf = Vec::new();
        // 超过 36-bit（> 0xF_FFFF_FFFF）的 40-bit 地址，绝不能截断高位
        append_write_byte_packet(&mut buf, 0x12_3456_8000, 0x69);
        let pkt = String::from_utf8(buf).unwrap();
        assert!(pkt.starts_with("$M1234568000,1:69#"));
        let expected_ck = rsp_checksum(b"M1234568000,1:69");
        assert_eq!(pkt, format!("$M1234568000,1:69#{expected_ck:02x}"));
    }

    #[test]
    fn arm64_le_register_roundtrip_and_brk_encoding() {
        let pc = 0x0000_0001_0428_c100u64;
        let enc = encode_u64_le_hex(pc);
        assert_eq!(enc, "00c1280401000000");
        assert_eq!(decode_u64_le_hex(&enc), Some(pc));
        assert_eq!(u32::from_le_bytes([0xa0, 0x01, 0x3e, 0xd4]), BRK_F00D_INSN);
    }

    #[test]
    fn parses_debugserver_stop_reply_registers() {
        let pkt = "T05thread:1a2b;00:0000001001000000;01:0000000600000000;10:0100000000000000;20:04c1280401000000;";
        let stop = parse_stop_reply(pkt).unwrap();
        assert_eq!(stop.signal, 0x05);
        assert_eq!(stop.regs.get(&0x00), Some(&0x0000_0001_1000_0000));
        assert_eq!(stop.regs.get(&0x01), Some(&0x0000_0000_0600_0000)); // 96 MiB
        assert_eq!(stop.regs.get(&0x10), Some(&1));
        assert_eq!(stop.regs.get(&0x20), Some(&0x0000_0001_0428_c104));
    }

    #[test]
    fn page_range_handles_96mib_and_unaligned_edges() {
        // 96 MiB = 6144 * 16 KiB
        let (sp, pages) = compute_page_range(0x1_1000_0000, 96 * 1024 * 1024).unwrap();
        assert_eq!(sp, 0x1_1000_0000);
        assert_eq!(pages, 6144);
        // 跨页非对齐 2 字节应覆盖 2 页
        let (sp2, pages2) = compute_page_range(0x1_1000_3fff, 2).unwrap();
        assert_eq!(sp2, 0x1_1000_0000);
        assert_eq!(pages2, 2);
        // 拒绝 0 基址与超 2 GiB
        assert!(compute_page_range(0, 16384).is_err());
        assert!(compute_page_range(0x1_0000_0000, 3 * 1024 * 1024 * 1024).is_err());
    }

    #[test]
    fn bundle_id_and_manifest_path_safety() {
        assert!(validate_bundle_id("com.example.Andarium.TEAM123").is_ok());
        assert!(validate_bundle_id("bad id; rm -rf /").is_err());
        assert!(is_safe_rel_path("Firmware/044-04998-038.dmg.trustcache"));
        assert!(!is_safe_rel_path("../etc/passwd"));
        assert!(!is_safe_rel_path("/abs/path"));
    }

    #[test]
    fn cryptex_ddi_selection_handles_os_version_and_service_fallback() {
        assert!(should_use_cryptex_ddi("27.0", false));
        assert!(should_use_cryptex_ddi("26.4", false));
        assert!(should_use_cryptex_ddi("26.4.1", false));
        // 即使系统版本号键缺失或返回空字符串，只要 RSD 服务表暴露 cryptexd 仍必须走 Cryptex1 分支
        assert!(should_use_cryptex_ddi("", true));
        assert!(should_use_cryptex_ddi("18.3", true));
        // 老系统且无 cryptexd 服务才回落至 Personalized DDI
        assert!(!should_use_cryptex_ddi("18.3", false));
        assert!(!should_use_cryptex_ddi("26.3.1", false));
        assert!(!should_use_cryptex_ddi("", false));
    }
}

/// A paired-device session that can only operate on the existing process of
/// an approved bundle. There is deliberately no fallback to launch_app here.
type Remote = RemoteServerClient<Box<dyn idevice::ReadWrite + 'static>>;
pub(crate) struct ExistingSession {
    link: PhoneLink,
    remote: Remote,
}

fn parse_pid(reply: Option<plist::Value>) -> Result<Option<u64>, String> {
    match reply {
        Some(plist::Value::Integer(v)) => match v.as_signed() {
            Some(0 | -1) => Ok(None),
            Some(n) if (2..=i32::MAX as i64).contains(&n) => Ok(Some(n as u64)),
            _ => Err("pid_invalid".into()),
        },
        _ => Err("pid_lookup_unavailable".into()),
    }
}

impl ExistingSession {
    pub async fn connect(
        targets: Vec<(SocketAddr, ConnectOptions)>,
        ddi_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if targets.is_empty()
            || targets.iter().any(|(_, o)| {
                !o.strict_target || o.expected_udid.as_deref().is_none_or(str::is_empty)
            })
        {
            return Err("not_paired".into());
        }
        // Prefer the most recently verified route. A healthy LAN connection
        // should never wait for a stale VPN address on every poll.
        let mut found = None;
        for (addr, opts) in targets {
            if let Ok(Ok(link)) = tokio::time::timeout(
                Duration::from_secs(4),
                phone::connect_with(addr, PAIRING_FILE, &opts),
            )
            .await
            {
                found = Some((addr, opts, link));
                break;
            }
        }
        let (addr, opts, link) = found.ok_or("offline")?;
        let expected = opts.expected_udid.clone().ok_or("not_paired")?;
        let mut link = if let Some(dir) = ddi_dir {
            ensure_ddi_and_services(addr, opts, link, dir)
                .await
                .map_err(|_| "ddi_unavailable")?
                .0
        } else {
            if !has_jit_services(&link) {
                return Err("ddi_unavailable".into());
            }
            link
        };
        if prop(&link, "UniqueDeviceID") != expected {
            return Err("identity_changed".into());
        }
        let mut remote = Remote::connect_rsd(&mut link.adapter, &mut link.hs)
            .await
            .map_err(|_| "dvt_unavailable")?;
        remote
            .read_message(0)
            .await
            .map_err(|_| "dvt_unavailable")?;
        Ok(Self { link, remote })
    }

    /// Resolve the exact application identifier. Never guess from a process
    /// name, foreground status, user input PID or a partial bundle match.
    pub async fn running_pid(&mut self, bundle: &str) -> Result<Option<u64>, String> {
        use idevice::dvt::message::AuxValue;
        validate_bundle_id(bundle)?;
        let mut pc = self
            .remote
            .make_channel("com.apple.instruments.server.services.processcontrol")
            .await
            .map_err(|_| "pid_lookup_unavailable")?;
        pc.call_method(
            Some("processIdentifierForBundleIdentifier:"),
            Some(vec![AuxValue::archived_value(bundle.to_owned())]),
            true,
        )
        .await
        .map_err(|_| "pid_lookup_unavailable")?;
        let msg = pc
            .read_message()
            .await
            .map_err(|_| "pid_lookup_unavailable")?;
        parse_pid(msg.data)
    }

    /// Recheck installation identity and developer signing on the device just
    /// before attaching. A stale install receipt cannot authorize another app.
    pub async fn check_application(
        &mut self,
        record: &crate::inventory::Entry,
    ) -> Result<(), String> {
        if prop(&self.link, "UniqueDeviceID") != record.device {
            return Err("identity_changed".into());
        }
        let apps = phone::installed_apps(&mut self.link)
            .await
            .map_err(|_| "device_query_failed")?;
        let app = apps.get(&record.bundle).ok_or("app_missing")?;
        if !record.matches_version(app) {
            return Err("app_changed".into());
        }
        let ent = crate::inventory::entitlements(app).ok_or("developer_profile_required")?;
        let identity = format!("{}.{}", record.team, record.bundle);
        if ent
            .get("application-identifier")
            .and_then(|e| e.as_string())
            != Some(identity.as_str())
            || ent.get("get-task-allow").and_then(|e| e.as_boolean()) != Some(true)
        {
            return Err("developer_profile_required".into());
        }
        let profiles = crate::phone_profiles(&mut self.link)
            .await
            .map_err(|_| "device_query_failed")?;
        if !profiles.iter().any(|p| {
            p.bundle_id.as_deref() == Some(record.bundle.as_str())
                && p.team_id.as_deref() == Some(record.team.as_str())
                && p.expires
                    .is_some_and(|d| std::time::SystemTime::from(d) > std::time::SystemTime::now())
        }) {
            return Err("developer_profile_required".into());
        }
        Ok(())
    }

    pub async fn attach_existing(
        &mut self,
        bundle: &str,
        expected: u64,
        accept: impl FnOnce() -> bool,
    ) -> Result<AutoOutcome, String> {
        let mut dp = tokio::time::timeout(
            Duration::from_secs(8),
            DebugProxyClient::<Box<dyn idevice::ReadWrite + 'static>>::connect_rsd(
                &mut self.link.adapter,
                &mut self.link.hs,
            ),
        )
        .await
        .map_err(|_| "debug_unavailable")?
        .map_err(|_| "debug_unavailable")?;
        let actual = tokio::time::timeout(Duration::from_secs(4), self.running_pid(bundle))
            .await
            .map_err(|_| "pid_lookup_unavailable")??;
        if actual != Some(expected) {
            return Err("process_changed".into());
        }
        if !accept() {
            return Err("cancelled".into());
        }
        // Reuse the normal AirDock handshake. An ambiguous result must not
        // lead to a second attach on the same live process.
        let outcome = tokio::time::timeout(
            Duration::from_secs(45),
            run_txm_gdb_handshake(&mut dp, expected, Duration::from_secs(12)),
        )
        .await;
        let Ok(Ok(outcome)) = outcome else {
            let _ = safe_detach(&mut dp).await;
            return Ok(AutoOutcome::Unconfirmed);
        };
        Ok(classify_auto(&outcome))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOutcome {
    Verified,
    Classic,
    Unconfirmed,
}

fn classify_auto(o: &HandshakeOutcome) -> AutoOutcome {
    if !o.detached {
        return AutoOutcome::Unconfirmed;
    }
    if o.mode == "txm_brk_f00d" && o.pages_prepared > 0 && o.regions_prepared > 0 {
        AutoOutcome::Verified
    } else if o.mode == "classic_attach_detach" {
        AutoOutcome::Classic
    } else {
        AutoOutcome::Unconfirmed
    }
}

#[cfg(test)]
mod existing_tests {
    use super::*;
    #[test]
    fn accept_only_positive_app_process_identifiers() {
        assert_eq!(parse_pid(Some(24i64.into())).unwrap(), Some(24));
        assert_eq!(parse_pid(Some(0i64.into())).unwrap(), None);
        assert_eq!(parse_pid(Some((-1i64).into())).unwrap(), None);
        assert!(parse_pid(Some(1i64.into())).is_err());
        assert!(parse_pid(None).is_err());
        assert!(parse_pid(Some("24".into())).is_err());
    }
    #[test]
    fn empty_or_incomplete_handshake_is_not_confirmed() {
        let mut o = HandshakeOutcome {
            mode: "classic_attach_detach".into(),
            regions_prepared: 0,
            pages_prepared: 0,
            detached: true,
        };
        assert_eq!(classify_auto(&o), AutoOutcome::Classic);
        o.mode = "txm_brk_f00d".into();
        assert_eq!(classify_auto(&o), AutoOutcome::Unconfirmed);
        o.pages_prepared = 4;
        o.regions_prepared = 1;
        assert_eq!(classify_auto(&o), AutoOutcome::Verified);
        o.detached = false;
        assert_eq!(classify_auto(&o), AutoOutcome::Unconfirmed);
    }
}
