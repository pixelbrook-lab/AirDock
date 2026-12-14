//! 无线安装队列、IPA 安全校验、NVMe 分阶段解压与活动台账（取代 `manager.py` + `manager_exec.py`）。
//!
//! 关键特性：
//! - 100% 兼容现网 `manager.json` 与 `activities.json` Schema；
//! - 彻底废除 `manager_exec.py`（`RLIMIT_AS=768 MiB`）与子进程 fork，全部进程内直调 Rust 核心；
//! - 严格仅在 NVMe 持久化目录 `manager/temporary/<id>/` 暂存与解压，绝不触碰 `/tmp`；
//! - 同时支持旧版 JSON Base64 分片与新版原生二进制流式分片（供阶段 2 `uhttpd -F` 4–16 MiB 直传）。

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::backups::{BackupBeginToken, ProfileBackups};
use crate::config::{atomic_write_json, atomic_write_private, disk_free_bytes, now_f64, now_secs};
use crate::phone::ConnectOptions;
use crate::registry::{remember_device, DeviceRow};

pub const MIB: u64 = 1024 * 1024;
pub const TERMINAL_STATES: &[&str] = &[
    "installed",
    "failed",
    "cancelled",
    "expired",
    "needs_attention",
];

#[derive(Debug, Clone)]
pub struct QueueError {
    pub message: String,
    pub code: Option<String>,
}

impl QueueError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            code: None,
        }
    }

    pub fn with_code(msg: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            code: Some(code.into()),
        }
    }
}

impl From<String> for QueueError {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for QueueError {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

pub fn error_message_for_code(code: &str) -> Option<&'static str> {
    match code {
        "profile_cleanup_precheck_failed" => {
            Some("新签名后的清理预检或备份未完成，未继续删除旧描述文件；请查看详情")
        }
        "profile_cleanup_failed_restored" => {
            Some("旧描述文件清理未完成，已恢复尝试删除的文件；请查看详情")
        }
        "profile_cleanup_restore_required" => {
            Some("旧描述文件清理中断，自动恢复未能确认；请保持设备在线并从备份恢复")
        }
        "device_connection_failed" => {
            Some("无法连接设备：请解锁设备，确认 Wi-Fi 或 VPN 地址；仍失败时重新配对")
        }
        "account_verification_needed" => Some("Apple 账户需要验证，请在账户区域重新登录"),
        "certificate_unavailable_no_revocation" => {
            Some("无法取得签名证书；未撤销已有证书，请检查账户证书名额")
        }
        "device_registration_failed" => Some("Apple 设备注册失败，请检查账户授权"),
        "app_id_registration_failed" => {
            Some("Apple 应用标识注册请求失败；详细诊断已保存在服务器，请勿反复重试")
        }
        "app_id_quota_exceeded" => {
            Some("Apple 应用标识名额不足，需等待已有 App ID 到期后再上传安装")
        }
        "app_id_unavailable" => Some("应用标识已被其他开发者占用；已有应用未被改名或删除"),
        "app_id_invalid" => Some("Apple 拒绝了应用标识格式，请检查 IPA 包内标识"),
        "app_id_name_invalid" => Some("Apple 拒绝了应用注册名称，请检查 IPA 包内名称"),
        "profile_download_failed" => Some("签名描述文件获取失败，请稍后核对账户状态"),
        "app_group_configuration_invalid" => {
            Some("仓输入法主应用与键盘的共享组声明不一致，请核对 IPA")
        }
        "app_group_authorization_failed" => Some("Apple 未能为仓输入法和键盘关联共享组"),
        "app_group_profile_mismatch" => Some("仓输入法的描述文件缺少匹配的团队、应用标识或共享组"),
        "app_group_signature_mismatch" => Some("仓输入法签名后的共享组校验失败，安装已停止"),
        "code_signing_failed" => Some("应用签名失败，可能含有不支持的权限或组件"),
        "device_installation_failed" => Some("设备拒绝安装，请检查解锁状态、开发者模式和应用限制"),
        "installed_app_not_found" => Some("安装结果未能确认，请核对设备上的应用"),
        _ => None,
    }
}

pub fn version_tuple(s: &str) -> Result<(u32, u32, u32), QueueError> {
    let mut parts = Vec::new();
    for p in s.trim().split('.') {
        if p.is_empty() {
            parts.push(0);
        } else {
            parts.push(
                p.parse::<u32>()
                    .map_err(|_| QueueError::new("系统版本信息无效"))?,
            );
        }
    }
    Ok((
        parts.first().copied().unwrap_or(0),
        parts.get(1).copied().unwrap_or(0),
        parts.get(2).copied().unwrap_or(0),
    ))
}

enum MachoCheck {
    Slice(u64),
    NeedHeader(usize),
    Minimum(String),
}

fn macho_requirement(data: &[u8]) -> Result<MachoCheck, QueueError> {
    if data.len() < 32 {
        return Err(QueueError::new("应用可执行文件不完整"));
    }
    let magic = &data[0..4];
    if magic == [0xca, 0xfe, 0xba, 0xbe] || magic == [0xca, 0xfe, 0xba, 0xbf] {
        let is_64 = magic[3] == 0xbf;
        let n = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
        let stride = if is_64 { 32 } else { 20 };
        if n == 0 || n > 32 || 8 + stride * n > data.len() {
            return Err(QueueError::new("通用二进制头无效"));
        }
        for i in 0..n {
            let off = 8 + stride * i;
            let cpu = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
            if cpu == 0x0100_000c {
                let slice_off = if is_64 {
                    u64::from_be_bytes(data[off + 8..off + 16].try_into().unwrap())
                } else {
                    u32::from_be_bytes(data[off + 8..off + 12].try_into().unwrap()) as u64
                };
                return Ok(MachoCheck::Slice(slice_off));
            }
        }
        return Err(QueueError::new("IPA 不包含 ARM64 可执行文件"));
    }
    if magic != [0xcf, 0xfa, 0xed, 0xfe] {
        return Err(QueueError::new("应用不是支持的 iOS ARM64 二进制"));
    }
    let cpu = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let ncmds = u32::from_le_bytes(data[16..20].try_into().unwrap());
    let sizeofcmds = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
    if cpu != 0x0100_000c || ncmds > 4096 || sizeofcmds > (4 * MIB) as usize {
        return Err(QueueError::new("应用架构或加载命令无效"));
    }
    if data.len() < 32 + sizeofcmds {
        return Ok(MachoCheck::NeedHeader(32 + sizeofcmds));
    }
    let mut off = 32usize;
    let mut minimum = "0".to_string();
    for _ in 0..ncmds {
        if off + 8 > 32 + sizeofcmds {
            return Err(QueueError::new("Mach-O 加载命令损坏"));
        }
        let cmd = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let count = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
        if count < 8 || off + count > 32 + sizeofcmds {
            return Err(QueueError::new("Mach-O 加载命令损坏"));
        }
        if cmd == 0x21 || cmd == 0x2c {
            if count < 20 || u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap()) != 0 {
                return Err(QueueError::new(
                    "这是加密的 App Store 二进制，不能直接重签安装",
                ));
            }
        }
        if cmd == 0x32 {
            if count < 24 || u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap()) != 2 {
                return Err(QueueError::new("应用二进制不是 iOS 平台"));
            }
            let v = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
            minimum = format!("{}.{}.{}", v >> 16, (v >> 8) & 255, v & 255);
        } else if cmd == 0x25 {
            if count < 16 {
                return Err(QueueError::new("Mach-O 版本命令损坏"));
            }
            let v = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            minimum = format!("{}.{}.{}", v >> 16, (v >> 8) & 255, v & 255);
        }
        off += count;
    }
    Ok(MachoCheck::Minimum(minimum))
}

fn is_safe_zip_name(name: &str) -> bool {
    if name.is_empty() || name.contains('\\') || name.contains(':') || name.starts_with('/') {
        return false;
    }
    for comp in Path::new(name).components() {
        match comp {
            Component::Normal(_) => {}
            _ => return false,
        }
    }
    true
}

/// 完整静态校验 IPA（安全条目、解压总量上限、主 Info.plist、ARM64 未加密 Mach-O）。
pub fn inspect_ipa(path: &Path, expanded_limit: u64) -> Result<Value, QueueError> {
    let file = File::open(path).map_err(|_| QueueError::new("无法打开上传的 IPA 文件"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|_| QueueError::new("IPA 不是有效的 ZIP 归档"))?;
    let count = archive.len();
    if count == 0 || count > 20_000 {
        return Err(QueueError::new("IPA 文件数超出限制"));
    }
    let mut total: u64 = 0;
    let mut seen: HashSet<String> = HashSet::with_capacity(count);
    let mut roots: Vec<String> = Vec::new();
    let mut all_names: Vec<String> = Vec::with_capacity(count);

    for i in 0..count {
        let entry = archive
            .by_index_raw(i)
            .map_err(|_| QueueError::new("IPA 条目损坏"))?;
        let name = entry.name().to_string();
        let mode = entry.unix_mode().unwrap_or(0);
        let is_symlink = (mode & 0o170000) == 0o120000;
        let comp_ok = matches!(
            entry.compression(),
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        );
        if !is_safe_zip_name(&name)
            || !seen.insert(name.clone())
            || is_symlink
            || entry.encrypted()
            || !comp_ok
        {
            return Err(QueueError::new("IPA 包含不安全或不支持的 ZIP 条目"));
        }
        total = total.saturating_add(entry.size());
        if total > expanded_limit {
            return Err(QueueError::new("IPA 解压后超过可用空间或体积上限"));
        }
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 3
            && parts[0] == "Payload"
            && parts[1].ends_with(".app")
            && parts[2] == "Info.plist"
        {
            roots.push(name.clone());
        }
        all_names.push(name);
    }

    if roots.len() != 1 {
        return Err(QueueError::new("IPA 必须包含一个主应用"));
    }
    let info_name = &roots[0];
    let info_bytes = {
        let mut e = archive
            .by_name(info_name)
            .map_err(|_| QueueError::new("读取 Info.plist 失败"))?;
        if e.size() > 4 * MIB {
            return Err(QueueError::new("应用信息文件过大"));
        }
        let mut buf = Vec::with_capacity(e.size() as usize);
        e.read_to_end(&mut buf)
            .map_err(|_| QueueError::new("读取 Info.plist 失败"))?;
        buf
    };
    let info_val = plist::from_bytes::<plist::Value>(&info_bytes)
        .map_err(|_| QueueError::new("Info.plist 格式无效"))?;
    let info = info_val
        .as_dictionary()
        .ok_or_else(|| QueueError::new("Info.plist 格式无效"))?;

    let bundle = info
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or_else(|| QueueError::new("应用标识无效"))?
        .to_string();
    let executable = info
        .get("CFBundleExecutable")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\'))
        .ok_or_else(|| QueueError::new("应用可执行文件路径无效"))?
        .to_string();

    let app_root = info_name.rsplit_once('/').unwrap().0.to_string();
    let exec_path = format!("{app_root}/{executable}");
    let min_macho = {
        let mut e = archive
            .by_name(&exec_path)
            .map_err(|_| QueueError::new("缺少主可执行文件"))?;
        let mut head = vec![0u8; 65536];
        let mut read_n = 0usize;
        while read_n < head.len() {
            let n = e
                .read(&mut head[read_n..])
                .map_err(|_| QueueError::new("读取主可执行文件失败"))?;
            if n == 0 {
                break;
            }
            read_n += n;
        }
        head.truncate(read_n);
        let mut check = macho_requirement(&head)?;
        if let MachoCheck::Slice(offset) = check {
            // 对 ZIP 流式跳过至 ARM64 slice 偏移，再读 64 KiB
            let mut to_skip = offset.saturating_sub(read_n as u64);
            let mut scratch = [0u8; 32768];
            while to_skip > 0 {
                let want = (to_skip as usize).min(scratch.len());
                let n = e
                    .read(&mut scratch[..want])
                    .map_err(|_| QueueError::new("读取通用二进制切片失败"))?;
                if n == 0 {
                    return Err(QueueError::new("通用二进制切片越界"));
                }
                to_skip -= n as u64;
            }
            head.resize(65536, 0);
            let mut r2 = 0usize;
            while r2 < head.len() {
                let n = e
                    .read(&mut head[r2..])
                    .map_err(|_| QueueError::new("读取 ARM64 切片失败"))?;
                if n == 0 {
                    break;
                }
                r2 += n;
            }
            head.truncate(r2);
            check = macho_requirement(&head)?;
        }
        if let MachoCheck::NeedHeader(need) = check {
            let mut extra = vec![0u8; need.saturating_sub(head.len())];
            e.read_exact(&mut extra)
                .map_err(|_| QueueError::new("读取完整 Mach-O 头失败"))?;
            head.extend_from_slice(&extra);
            check = macho_requirement(&head)?;
        }
        match check {
            MachoCheck::Minimum(m) => m,
            _ => return Err(QueueError::new("可执行文件无法验证")),
        }
    };

    let plist_min = info
        .get("MinimumOSVersion")
        .and_then(plist::Value::as_string)
        .unwrap_or("0");
    let minimum = if version_tuple(plist_min)? >= version_tuple(&min_macho)? {
        plist_min.to_string()
    } else {
        min_macho
    };

    let display_name = info
        .get("CFBundleDisplayName")
        .or_else(|| info.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .unwrap_or(&bundle)
        .chars()
        .take(256)
        .collect::<String>();
    let version = info
        .get("CFBundleShortVersionString")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .chars()
        .take(128)
        .collect::<String>();
    let build = info
        .get("CFBundleVersion")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .chars()
        .take(128)
        .collect::<String>();

    let mut developer = String::new();
    let mut original_team = String::new();
    let prov_name = format!("{app_root}/embedded.mobileprovision");
    if seen.contains(&prov_name) {
        if let Ok(mut pe) = archive.by_name(&prov_name) {
            if pe.size() <= 2 * MIB {
                let mut raw = Vec::new();
                if pe.read_to_end(&mut raw).is_ok() {
                    if let (Some(a), Some(b)) = (
                        raw.windows(6).position(|w| w == b"<plist"),
                        raw.windows(8).rposition(|w| w == b"</plist>"),
                    ) {
                        if a <= b {
                            if let Ok(pv) = plist::from_bytes::<plist::Value>(&raw[a..b + 8]) {
                                if let Some(pd) = pv.as_dictionary() {
                                    if let Some(tn) =
                                        pd.get("TeamName").and_then(plist::Value::as_string)
                                    {
                                        developer = tn.chars().take(256).collect();
                                    }
                                    if let Some(ti) = pd
                                        .get("TeamIdentifier")
                                        .and_then(plist::Value::as_array)
                                        .and_then(|a| a.first())
                                        .and_then(plist::Value::as_string)
                                    {
                                        original_team = ti.chars().take(128).collect();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(json!({
        "name": display_name,
        "bundle_id": bundle,
        "version": version,
        "build": build,
        "minimum_os": minimum,
        "expanded_bytes": total,
        "root": app_root,
        "original_team": original_team,
        "developer": developer,
        "metadata_source": "IPA Info.plist；开发者信息为包内声明",
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    #[serde(default = "default_max_ipa_mb")]
    pub max_ipa_mb: u64,
    #[serde(default = "default_reserve_mb")]
    pub reserve_mb: u64,
    #[serde(default = "default_queue_ttl_hours")]
    pub queue_ttl_hours: u64,
    #[serde(default = "default_device_name")]
    pub default_device_name: String,
    #[serde(default = "default_account_ref")]
    pub account_ref: String,
    #[serde(default = "default_network_mode")]
    pub network_mode: String,
    #[serde(default = "default_device_port")]
    pub device_port: u16,
    #[serde(default)]
    pub device_address: String,
    #[serde(default)]
    pub retry_after: f64,
    #[serde(default)]
    pub devices: Vec<DeviceRow>,
    #[serde(default)]
    pub default_device_id: Option<String>,
}

fn default_max_ipa_mb() -> u64 {
    2048
}
fn default_reserve_mb() -> u64 {
    512
}
fn default_queue_ttl_hours() -> u64 {
    6
}
fn default_device_name() -> String {
    "已配对设备".into()
}
fn default_account_ref() -> String {
    "saved-default".into()
}
fn default_network_mode() -> String {
    "auto".into()
}
fn default_device_port() -> u16 {
    49152
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            max_ipa_mb: 2048,
            reserve_mb: 512,
            queue_ttl_hours: 6,
            default_device_name: default_device_name(),
            account_ref: default_account_ref(),
            network_mode: default_network_mode(),
            device_port: 49152,
            device_address: String::new(),
            retry_after: 0.0,
            devices: Vec::new(),
            default_device_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ManagerDiskState {
    #[serde(default)]
    config: ManagerConfig,
    #[serde(default)]
    device: Value,
    #[serde(default)]
    jobs: Vec<Value>,
    #[serde(default)]
    notices: Vec<Value>,
}

#[derive(Debug, Clone)]
pub struct UploadTicket {
    pub job_id: String,
    pub expires_at: f64,
}

struct QueueInner {
    config: ManagerConfig,
    device: Value,
    jobs: Vec<Value>,
    notices: Vec<Value>,
    active_job_id: Option<String>,
    renewal_live: Option<Value>,
    backup_token: Option<BackupBeginToken>,
    backup_warning: Option<Value>,
    upload_tickets: HashMap<String, UploadTicket>,
}

pub struct InstallQueue {
    pub data_dir: PathBuf,
    pub root: PathBuf,
    pub temp: PathBuf,
    file: PathBuf,
    activities_file: PathBuf,
    pub backups: Arc<ProfileBackups>,
    pub auto_jit: Arc<crate::auto_jit::AutoJit>,
    pub activity_lock: Arc<tokio::sync::Mutex<()>>,
    pub wake: Arc<Notify>,
    inner: Mutex<QueueInner>,
}

impl InstallQueue {
    pub fn open(data_dir: &Path, activity_lock: Arc<tokio::sync::Mutex<()>>) -> Arc<Self> {
        let root = data_dir.join("manager");
        let temp = root.join("temporary");
        let _ = fs::create_dir_all(&temp);
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o700));
        let file = root.join("manager.json");
        let activities_file = root.join("activities.json");
        let backups = Arc::new(ProfileBackups::open(data_dir));

        let mut disk = match fs::read_to_string(&file) {
            Ok(raw) => serde_json::from_str::<ManagerDiskState>(&raw).unwrap_or_else(|_| {
                ManagerDiskState {
                    notices: vec![json!({
                        "id": uuid::Uuid::new_v4().simple().to_string(),
                        "message": "安装记录损坏，已重建；请核对设备",
                        "time": now_f64(),
                        "acked": false,
                    })],
                    ..Default::default()
                }
            }),
            Err(_) => ManagerDiskState::default(),
        };

        if !disk.device.is_object() {
            disk.device = json!({});
        }
        // 兼容旧版单设备升级至多设备注册表
        if disk.config.devices.is_empty() {
            if let Some(udid) = disk
                .device
                .get("udid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let addr = disk.config.device_address.clone();
                let _ = remember_device(
                    &mut disk.config.devices,
                    &mut disk.config.default_device_id,
                    data_dir,
                    &disk.device,
                    &addr,
                    None,
                );
                let _ = udid;
            }
        }

        // Seed before recovery or history retention can remove a verified installation.
        if let Err(e) = crate::inventory::Inventory::migrate(data_dir, &disk.jobs) {
            push_notice(
                &mut disk.notices,
                &format!("受管应用记录未保存，请检查磁盘和备份：{e}"),
                None,
            );
        }
        let me = Arc::new(Self {
            auto_jit: crate::auto_jit::AutoJit::open(data_dir),
            data_dir: data_dir.to_path_buf(),
            root,
            temp,
            file,
            activities_file,
            backups,
            activity_lock,
            wake: Arc::new(Notify::new()),
            inner: Mutex::new(QueueInner {
                config: disk.config,
                device: disk.device,
                jobs: disk.jobs,
                notices: disk.notices,
                active_job_id: None,
                renewal_live: None,
                backup_token: None,
                backup_warning: None,
                upload_tickets: HashMap::new(),
            }),
        });
        me.recover();
        me
    }

    fn recover(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut interrupted_notices: Vec<(String, String)> = Vec::new();
        for j in g.jobs.iter_mut() {
            let st = j
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if st == "uploading" {
                j["state"] = json!("cancelled");
                j["message"] = json!("服务重启，未完成的上传已清理");
            } else if matches!(
                st.as_str(),
                "connecting" | "signing" | "installing" | "verifying" | "cancelling"
            ) {
                let msg = "任务曾被中断；请核对设备上的应用后重新提交".to_string();
                j["state"] = json!("needs_attention");
                j["message"] = json!(&msg);
                if let Some(id) = j.get("id").and_then(Value::as_str) {
                    interrupted_notices.push((msg, id.to_string()));
                }
            }
            let new_st = j.get("state").and_then(Value::as_str).unwrap_or("");
            if TERMINAL_STATES.contains(&new_st) {
                self.clean_job_dir(j);
            }
        }
        for (msg, jid) in interrupted_notices {
            push_notice(&mut g.notices, &msg, Some(&jid));
        }
        let keep: HashSet<String> = g
            .jobs
            .iter()
            .filter(|j| j.get("state").and_then(Value::as_str) == Some("waiting"))
            .filter_map(|j| j.get("id").and_then(Value::as_str).map(String::from))
            .collect();
        if let Ok(entries) = fs::read_dir(&self.temp) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !keep.contains(&name) {
                    let _ = safe_remove_child(&self.temp, &ent.path());
                }
            }
        }
        let _ = self.save_locked(&mut g);
    }

    fn save_locked(&self, g: &mut QueueInner) -> Result<(), QueueError> {
        let mut active: Vec<Value> = Vec::new();
        let mut term: Vec<Value> = Vec::new();
        for j in g.jobs.drain(..) {
            let is_term = j
                .get("state")
                .and_then(Value::as_str)
                .is_some_and(|s| TERMINAL_STATES.contains(&s));
            if is_term {
                term.push(j);
            } else {
                active.push(j);
            }
        }
        // New completions are typically at the front of the old active list.
        let completed = |j: &Value| {
            j["finished"]
                .as_f64()
                .or_else(|| j["updated"].as_f64())
                .or_else(|| j["created"].as_f64())
                .unwrap_or(0.)
        };
        term.sort_by(|a, b| completed(b).total_cmp(&completed(a)));
        term.truncate(100);
        active.extend(term);
        g.jobs = active;
        if g.notices.len() > 30 {
            let cut = g.notices.len() - 30;
            g.notices.drain(0..cut);
        }
        loop {
            let disk = ManagerDiskState {
                config: g.config.clone(),
                device: g.device.clone(),
                jobs: g.jobs.clone(),
                notices: g.notices.clone(),
            };
            let bytes = serde_json::to_vec(&disk).map_err(|e| QueueError::new(e.to_string()))?;
            if bytes.len() <= 240 * 1024 {
                atomic_write_private(&self.file, &bytes).map_err(QueueError::new)?;
                return Ok(());
            }
            if let Some(pos) = g.jobs.iter().rposition(|j| {
                j.get("state")
                    .and_then(Value::as_str)
                    .is_some_and(|s| TERMINAL_STATES.contains(&s))
            }) {
                g.jobs.remove(pos);
            } else {
                return Err(QueueError::new("任务记录超过容量限制"));
            }
        }
    }

    fn clean_job_dir(&self, j: &mut Value) {
        if let Some(id) = j.get("id").and_then(Value::as_str) {
            let p = self.temp.join(id);
            if p.exists() || fs::symlink_metadata(&p).is_ok() {
                let _ = safe_remove_child(&self.temp, &p);
            }
        }
        j["reserved"] = json!(0);
    }

    pub fn devices_snapshot(&self) -> Vec<DeviceRow> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .devices
            .clone()
    }

    pub fn default_device_id(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .default_device_id
            .clone()
    }

    pub fn retry_after(&self) -> f64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .retry_after
    }

    pub fn network_mode(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .network_mode
            .clone()
    }

    pub fn device_port(&self) -> u16 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .device_port
    }

    pub fn device_address(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .device_address
            .clone()
    }

    pub fn remember_verified_device(
        &self,
        device: &Value,
        address: &str,
        pairing: Option<&str>,
    ) -> Result<DeviceRow, String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = &mut g.config;
        let old = cfg.devices.clone();
        let row = remember_device(
            &mut cfg.devices,
            &mut cfg.default_device_id,
            &self.data_dir,
            device,
            address,
            pairing,
        )?;
        // Do not rewrite every job for an unchanged device heartbeat.
        let changed = old.iter().find(|d| d.id == row.id).is_none_or(|d| {
            d.name != row.name
                || d.model != row.model
                || d.os != row.os
                || d.pairing != row.pairing
                || d.addresses != row.addresses
                || d.name_source != row.name_source
                || (d.last_seen / 1800.).floor() != (row.last_seen / 1800.).floor()
        });
        if changed {
            self.save_locked(&mut g).map_err(|e| e.message)?;
        }
        Ok(row)
    }

    pub fn set_network_selection(
        &self,
        mode: &str,
        address: &str,
        device: Option<&Value>,
    ) -> Result<(), QueueError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dev) = device {
            let udid = dev.get("udid").and_then(Value::as_str).unwrap_or("");
            let known = g.device.get("udid").and_then(Value::as_str).unwrap_or("");
            if !known.is_empty() && known != udid {
                return Err(QueueError::new("设备与已配对的默认设备不一致"));
            }
            g.device = json!({
                "udid": udid,
                "name": dev.get("name").and_then(Value::as_str).unwrap_or(""),
                "os": dev.get("os").and_then(Value::as_str).unwrap_or(""),
                "model": dev.get("model").and_then(Value::as_str).unwrap_or(""),
            });
        }
        g.config.network_mode = mode.to_string();
        if !address.is_empty() {
            g.config.device_address = address.to_string();
        }
        crate::registry::write_device_choice(&self.data_dir, &g.config.device_address, mode)
            .map_err(QueueError::new)?;
        self.save_locked(&mut g)
    }

    pub fn resolve_targets(
        &self,
        selected: Option<&[String]>,
    ) -> Result<Vec<DeviceRow>, QueueError> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<String> = match selected {
            Some(list) => {
                if list.is_empty() || list.len() > 16 {
                    return Err(QueueError::new("请选择要安装的已配对设备"));
                }
                let mut dedup = Vec::new();
                for id in list {
                    if !dedup.contains(id) {
                        dedup.push(id.clone());
                    }
                }
                dedup
            }
            None => match &g.config.default_device_id {
                Some(id) => vec![id.clone()],
                None => return Ok(Vec::new()),
            },
        };
        let mut out = Vec::new();
        for id in ids {
            let row = g
                .config
                .devices
                .iter()
                .find(|r| r.id == id)
                .ok_or_else(|| QueueError::new("所选设备不存在，请刷新设备列表"))?;
            out.push(row.clone());
        }
        Ok(out)
    }

    pub fn record_activity(
        &self,
        device_id: &str,
        device_name: &str,
        ok: bool,
        title: &str,
        code: Option<&str>,
        diagnostic: Option<&str>,
    ) {
        let _g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<Value> = fs::read_to_string(&self.activities_file)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let mut rec = json!({
            "id": format!("activity:{}", uuid::Uuid::new_v4().simple()),
            "time": now_f64(),
            "ok": ok,
            "title": title,
            "kind": if title.starts_with("远程 JIT"){"jit"}else{"renew"},
            "partial": title.contains("部分完成"),
            "device_id": device_id,
            "device_name": device_name,
            "error_code": code.map(|c| c.chars().take(80).collect::<String>()),
        });
        if !ok {
            if let Some(d) = diagnostic {
                rec["diagnostic"] = json!(redact_emails(d).chars().take(8000).collect::<String>());
            }
        }
        rows.push(rec);
        if rows.len() > 500 {
            let cut = rows.len() - 500;
            rows.drain(0..cut);
        }
        let _ = atomic_write_json(&self.activities_file, &rows);
    }

    pub fn renewal_start(&self, udid: &str, device_name: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.backup_token = match self.backups.begin(udid) {
            Ok(tok) => Some(tok),
            Err(e) => {
                self.set_backup_warning_locked(&mut g, &e);
                None
            }
        };
        g.renewal_live = Some(json!({
            "kind": "renewal",
            "running": true,
            "ok": null,
            "started": now_f64(),
            "device_name": device_name,
            "lines": ["正在连接设备，查询应用签名…"],
        }));
    }

    pub fn renewal_line(&self, line: &str) {
        let clean: String = redact_emails(line).chars().take(2000).collect();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = g.renewal_live.as_mut() {
            if live.get("running").and_then(Value::as_bool) == Some(true) {
                if let Some(arr) = live.get_mut("lines").and_then(Value::as_array_mut) {
                    arr.push(Value::String(clean));
                    if arr.len() > 160 {
                        let cut = arr.len() - 160;
                        arr.drain(0..cut);
                    }
                }
            }
        }
    }

    pub fn renewal_finish(&self, ok: bool, err_code: Option<&str>, err_msg: Option<&str>) {
        let token = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(live) = g.renewal_live.as_mut() {
                live["running"] = json!(false);
                live["ok"] = json!(ok);
                live["finished"] = json!(now_f64());
                if ok {
                    live["lines"] = json!([]);
                } else {
                    let code = err_code.unwrap_or("operation_failed");
                    live["error_code"] = json!(code);
                    if let Some(arr) = live.get_mut("lines").and_then(Value::as_array_mut) {
                        arr.push(json!(format!("错误码：{code}")));
                        if let Some(msg) = err_msg {
                            arr.push(json!(redact_emails(msg)
                                .chars()
                                .take(2000)
                                .collect::<String>()));
                        }
                        if arr.len() > 160 {
                            let cut = arr.len() - 160;
                            arr.drain(0..cut);
                        }
                    }
                }
            }
            g.backup_token.take()
        };
        if let Some(tok) = token {
            if let Err(e) = self.backups.finish(&tok, ok) {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                self.set_backup_warning_locked(&mut g, &e);
            }
        }
    }

    pub fn renewal_summary(&self, partial: bool, title: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = g.renewal_live.as_mut() {
            job["partial"] = json!(partial);
            job["summary"] = json!(title);
        }
    }

    pub fn renewal_job(&self) -> Option<Value> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .renewal_live
            .clone()
    }

    fn set_backup_warning_locked(&self, g: &mut QueueInner, code_or_err: &str) {
        let code = if code_or_err.starts_with("backup_") {
            code_or_err
        } else {
            "backup_retention_failed"
        };
        g.backup_warning = Some(json!({
            "code": code,
            "message": "备份维护未完成；不影响本次续签结果",
            "time": now_f64() as u64,
            "detail": code_or_err,
        }));
        self.backups.log_event(
            code,
            "备份维护未完成；不影响本次续签结果",
            Some(code_or_err),
        );
    }

    pub fn public(&self, device_states: &HashMap<String, Value>) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_f64();
        let mut cfg_val = serde_json::to_value(&g.config).unwrap_or_else(|_| json!({}));
        if let Some(obj) = cfg_val.as_object_mut() {
            obj.remove("devices");
        }
        let devices: Vec<Value> = g
            .config
            .devices
            .iter()
            .map(|r| {
                let observed = device_states.get(&r.id).and_then(|st| {
                    if st.get("last_probe").and_then(Value::as_f64).unwrap_or(0.0) > 0.0 {
                        st.get("online").and_then(Value::as_bool)
                    } else {
                        None
                    }
                });
                r.to_public(now, observed)
            })
            .collect();
        let device_names: HashMap<String, String> = g
            .config
            .devices
            .iter()
            .map(|r| (r.udid.clone(), r.display_name()))
            .collect();
        let mut backup_view = self.backups.view(&device_names);
        if let Some(obj) = backup_view.as_object_mut() {
            if !obj.contains_key("maintenance_warning") {
                obj.insert(
                    "maintenance_warning".into(),
                    g.backup_warning.clone().unwrap_or(Value::Null),
                );
            }
        }
        let activities: Vec<Value> = fs::read_to_string(&self.activities_file)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let notices: Vec<Value> = g
            .notices
            .iter()
            .filter(|n| n.get("acked").and_then(Value::as_bool) != Some(true))
            .cloned()
            .collect();
        let free_bytes = disk_free_bytes(&self.root).unwrap_or(0);
        json!({
            "config": cfg_val,
            "device": g.device,
            "devices": devices,
            "free_bytes": free_bytes,
            "jobs": g.jobs,
            "renewal_records": parse_renewal_records(&self.data_dir.join("renew.log")),
            "activities": activities,
            "profile_backups": backup_view,
            "notices": notices,
            "busy": g.active_job_id.is_some(),
        })
    }

    fn pending_reservations_locked(g: &QueueInner, exclude: Option<&str>) -> u64 {
        let excluded_group = exclude.and_then(|ex| {
            g.jobs
                .iter()
                .find(|j| j.get("id").and_then(Value::as_str) == Some(ex))
                .and_then(|j| {
                    j.get("group_id")
                        .or_else(|| j.get("id"))
                        .and_then(Value::as_str)
                        .map(String::from)
                })
        });
        let mut groups: HashMap<String, u64> = HashMap::new();
        for j in &g.jobs {
            let st = j.get("state").and_then(Value::as_str).unwrap_or("");
            if TERMINAL_STATES.contains(&st) {
                continue;
            }
            let group = j
                .get("group_id")
                .or_else(|| j.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if excluded_group.as_deref() == Some(group.as_str()) {
                continue;
            }
            let reserved = j.get("reserved").and_then(Value::as_u64).unwrap_or(0);
            let received = j.get("received").and_then(Value::as_u64).unwrap_or(0);
            let need = reserved.saturating_sub(received);
            let e = groups.entry(group).or_insert(0);
            if need > *e {
                *e = need;
            }
        }
        groups.values().sum()
    }

    fn free_for_locked(&self, g: &QueueInner, exclude: Option<&str>) -> i64 {
        let free = disk_free_bytes(&self.root).unwrap_or(0) as i64;
        let reserve = (g.config.reserve_mb * MIB) as i64;
        let pending = Self::pending_reservations_locked(g, exclude) as i64;
        free - reserve - pending
    }

    pub fn preflight(&self, body: &Value) -> Result<Value, QueueError> {
        let selected_ids: Option<Vec<String>> =
            body.get("device_ids").and_then(Value::as_array).map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            });
        let targets = self.resolve_targets(selected_ids.as_deref())?;

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let size = body
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| QueueError::new("IPA 超过单文件上限"))?;
        let filename = body
            .get("filename")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("请选择 IPA 文件"))?;
        let release = body
            .get("release_info")
            .and_then(Value::as_str)
            .unwrap_or("");
        if release.chars().count() > 1024 {
            return Err(QueueError::new("发布信息不能超过 1024 字"));
        }
        if size == 0 || size > g.config.max_ipa_mb * MIB {
            return Err(QueueError::new(format!(
                "IPA 超过单文件上限（当前 {} MB，可在安装设置中调高至 4096 MB）",
                g.config.max_ipa_mb
            )));
        }
        if !filename.to_ascii_lowercase().ends_with(".ipa") {
            return Err(QueueError::new("请选择 IPA 文件"));
        }
        let active_uploads = g
            .jobs
            .iter()
            .filter(|j| {
                !j["state"]
                    .as_str()
                    .is_some_and(|s| TERMINAL_STATES.contains(&s))
            })
            .filter_map(|j| j["group_id"].as_str().or_else(|| j["id"].as_str()))
            .collect::<HashSet<_>>();
        if active_uploads.len() >= 3 {
            return Err(QueueError::new("安装队列已满，最多等待三个上传批次"));
        }
        // 预留 2x 体积 + 256 MiB（解压后会立即清理当前任务的 original.ipa，且就地签名不翻倍占盘）
        let reserve = size.saturating_mul(2).saturating_add(256 * MIB);
        if self.free_for_locked(&g, None) < reserve as i64 {
            return Err(QueueError::new(
                "磁盘空间不足：需预留上传、解压、签名空间和系统安全余量",
            ));
        }

        let ident = uuid::Uuid::new_v4().simple().to_string();
        let now = now_f64();
        let dir = self.temp.join(&ident);
        fs::create_dir_all(&dir).map_err(|e| QueueError::new(format!("创建上传目录失败: {e}")))?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dir.join("original.ipa"))
            .map_err(|e| QueueError::new(format!("创建临时文件失败: {e}")))?;

        let clean_name = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.ipa")
            .chars()
            .take(256)
            .collect::<String>();

        let mut job = json!({
            "id": ident,
            "state": "uploading",
            "filename": clean_name,
            "size": size,
            "received": 0u64,
            "reserved": reserve,
            "created": now,
            "updated": now,
            "expires": now + (g.config.queue_ttl_hours as f64) * 3600.0,
            "message": "等待上传",
            "device_name": g.config.default_device_name,
            "account_ref": "saved-default",
            "release_info": release,
            "monitor_jit":body["monitor_jit"].as_bool().unwrap_or(false),
        });
        if !targets.is_empty() {
            let first = &targets[0];
            job["target"] = serde_json::to_value(first).unwrap();
            job["device_name"] = json!(first.display_name());
            job["pending_targets"] = serde_json::to_value(&targets[1..]).unwrap();
            job["group_id"] = json!(ident);
        }

        // 同步签发绑定单次任务的 Upload Ticket（供同源 uhttpd -F 原生流式 PUT 直传使用）
        let ticket = uuid::Uuid::new_v4().simple().to_string();
        g.upload_tickets.insert(
            ticket.clone(),
            UploadTicket {
                job_id: ident.clone(),
                expires_at: now + 7200.0,
            },
        );
        g.jobs.push(job.clone());
        self.save_locked(&mut g)?;
        Ok(json!({
            "job": job,
            "chunk_bytes": 32768,
            "stream_chunk_bytes": 4 * MIB,
            "upload_ticket": ticket,
        }))
    }

    pub fn verify_upload_ticket(&self, ticket: &str, job_id: &str) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_f64();
        g.upload_tickets.retain(|_, t| t.expires_at > now);
        g.upload_tickets
            .get(ticket)
            .is_some_and(|t| t.job_id == job_id && t.expires_at > now)
    }

    pub fn chunk_base64(&self, body: &Value) -> Result<Value, QueueError> {
        let id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("任务标识无效"))?;
        let offset = body
            .get("offset")
            .and_then(Value::as_u64)
            .ok_or_else(|| QueueError::new("上传偏移无效"))?;
        let data_b64 = body
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("上传数据无效"))?;
        let raw = B64
            .decode(data_b64)
            .map_err(|_| QueueError::new("上传数据无效"))?;
        if raw.is_empty() || raw.len() > 32768 {
            return Err(QueueError::new("上传数据超过允许范围"));
        }
        self.chunk_raw(id, offset, &raw)
    }

    /// 原生二进制分片写入（支持 32 KiB ～ 32 MiB，供旧接口与阶段 2 流式直传共用）。
    pub fn chunk_raw(&self, id: &str, offset: u64, raw: &[u8]) -> Result<Value, QueueError> {
        validate_job_id(id)?;
        if raw.is_empty() || raw.len() > (32 * MIB) as usize {
            return Err(QueueError::new("上传数据超过允许范围"));
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let idx = g
            .jobs
            .iter()
            .position(|j| j.get("id").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| QueueError::new("任务不存在"))?;
        if g.jobs[idx].get("state").and_then(Value::as_str) != Some("uploading") {
            return Err(QueueError::new("任务不在上传状态"));
        }
        let received = g.jobs[idx]
            .get("received")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let size = g.jobs[idx].get("size").and_then(Value::as_u64).unwrap_or(0);
        if offset != received {
            // A response may be lost *after* the write. Acknowledge only the identical
            // last segment, never accept an overlap with different content.
            if offset.checked_add(raw.len() as u64) == Some(received) {
                let mut last = vec![0; raw.len()];
                let same = File::open(self.temp.join(id).join("original.ipa"))
                    .and_then(|mut f| {
                        f.seek(SeekFrom::Start(offset))?;
                        f.read_exact(&mut last)
                    })
                    .is_ok()
                    && last == raw;
                if same {
                    return Ok(json!({"received":received,"replayed":true}));
                }
            }
            return Err(QueueError::new("上传偏移不一致，请核对文件后重新上传"));
        }
        if received.saturating_add(raw.len() as u64) > size {
            return Err(QueueError::new("上传数据超过允许范围"));
        }
        if self.free_for_locked(&g, Some(id)) < raw.len() as i64 {
            self.end_job_locked(&mut g, idx, "failed", "磁盘空间不足，上传文件已清理");
            return Err(QueueError::new("磁盘空间不足，上传文件已清理"));
        }
        let path = self.temp.join(id).join("original.ipa");
        let write_res = OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut f| {
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(raw)
            });
        if write_res.is_err() {
            self.end_job_locked(&mut g, idx, "failed", "文件写入失败，临时文件已清理");
            return Err(QueueError::new("文件写入失败，临时文件已清理"));
        }
        let now = now_f64();
        let new_received = received + raw.len() as u64;
        g.jobs[idx]["received"] = json!(new_received);
        g.jobs[idx]["updated"] = json!(now);
        // 每次成功写入分片，滚动续期该任务 Upload Ticket，避免大包慢网中途过期
        for t in g.upload_tickets.values_mut() {
            if t.job_id == id {
                t.expires_at = t.expires_at.max(now + 600.0);
            }
        }
        if new_received % (4 * MIB) < raw.len() as u64 || new_received == size {
            self.save_locked(&mut g)?;
        }
        Ok(json!({"received": new_received}))
    }

    pub fn finish(&self, body: &Value) -> Result<Value, QueueError> {
        let id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("任务标识无效"))?;
        validate_job_id(id)?;
        let (path, limit, max_ipa_mb) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let j = g
                .jobs
                .iter()
                .find(|j| j.get("id").and_then(Value::as_str) == Some(id))
                .ok_or_else(|| QueueError::new("任务不存在"))?;
            let st = j.get("state").and_then(Value::as_str).unwrap_or("");
            let rec = j.get("received").and_then(Value::as_u64).unwrap_or(0);
            let sz = j.get("size").and_then(Value::as_u64).unwrap_or(0);
            if st != "uploading" || rec != sz {
                return Err(QueueError::new("IPA 尚未完整上传"));
            }
            let free_lim = (self.free_for_locked(&g, Some(id)) - (64 * MIB) as i64).max(0) as u64;
            let hard_lim = g.config.max_ipa_mb.saturating_mul(8).saturating_mul(MIB);
            (
                self.temp.join(id).join("original.ipa"),
                hard_lim.min(free_lim),
                g.config.max_ipa_mb,
            )
        };
        let _ = max_ipa_mb;

        // 锁外计算 SHA256 与校验 IPA，避免阻塞其它接口响应
        let computed = (|| -> Result<(String, Value), QueueError> {
            let mut f = File::open(&path).map_err(|_| QueueError::new("无法读取上传文件"))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 262_144];
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|_| QueueError::new("读取上传文件失败"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let sha = hex::encode(hasher.finalize());
            let meta = inspect_ipa(&path, limit)?;
            Ok((sha, meta))
        })();

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let idx = g
            .jobs
            .iter()
            .position(|j| j.get("id").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| QueueError::new("任务不存在"))?;
        if g.jobs[idx]["state"] != "uploading" {
            return Err(QueueError::new("上传已结束或取消，请刷新任务列表"));
        }
        g.upload_tickets.retain(|_, t| t.job_id != id);

        let (sha, meta) = match computed {
            Ok(v) => v,
            Err(e) => {
                self.end_job_locked(&mut g, idx, "failed", &e.message);
                return Err(e);
            }
        };

        let size = g.jobs[idx].get("size").and_then(Value::as_u64).unwrap_or(0);
        let received = g.jobs[idx]
            .get("received")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let expanded = meta
            .get("expanded_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reserved = size.saturating_add(expanded).saturating_add(64 * MIB);
        if self.free_for_locked(&g, Some(id)) < reserved.saturating_sub(received) as i64 {
            let msg = "IPA 解压后需要的空间不足";
            self.end_job_locked(&mut g, idx, "failed", msg);
            return Err(QueueError::new(msg));
        }

        g.jobs[idx]["sha256"] = json!(sha);
        g.jobs[idx]["metadata"] = meta;
        g.jobs[idx]["reserved"] = json!(reserved);
        g.jobs[idx]["state"] = json!("waiting");
        g.jobs[idx]["updated"] = json!(now_f64());
        g.jobs[idx]["message"] = json!("等待设备上线后签名安装");

        let pending_targets: Vec<Value> = g.jobs[idx]
            .as_object_mut()
            .and_then(|o| o.remove("pending_targets"))
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let template = g.jobs[idx].clone();
        let mut siblings = Vec::new();
        for tgt in pending_targets {
            let mut sib = template.clone();
            let sid = uuid::Uuid::new_v4().simple().to_string();
            sib["id"] = json!(sid);
            sib["device_name"] = json!(tgt
                .get("alias")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| tgt.get("name").and_then(Value::as_str))
                .or_else(|| tgt.get("model").and_then(Value::as_str))
                .unwrap_or("iOS 设备"));
            sib["target"] = tgt;
            let sdir = self.temp.join(&sid);
            if fs::create_dir_all(&sdir).is_err()
                || fs::set_permissions(&sdir, fs::Permissions::from_mode(0o700)).is_err()
                || fs::hard_link(&path, sdir.join("original.ipa")).is_err()
            {
                for mut s in siblings {
                    self.clean_job_dir(&mut s);
                }
                self.end_job_locked(&mut g, idx, "failed", "无法创建多设备任务，临时文件已清理");
                return Err(QueueError::new("无法创建多设备任务，临时文件已清理"));
            }
            siblings.push(sib);
        }
        if let Some(tid) = g.jobs[idx]
            .get("target")
            .and_then(|t| t.get("id"))
            .and_then(Value::as_str)
            .map(String::from)
        {
            g.config.default_device_id = Some(tid);
        }
        g.jobs.extend(siblings);
        let result_job = g.jobs[idx].clone();
        self.save_locked(&mut g)?;
        self.wake.notify_one();
        Ok(json!({"job": result_job}))
    }

    fn end_job_locked(&self, g: &mut QueueInner, idx: usize, state: &str, message: &str) {
        self.mark_ended_locked(g, idx, state, message);
        let _ = self.save_locked(g);
    }

    fn mark_ended_locked(&self, g: &mut QueueInner, idx: usize, state: &str, message: &str) {
        let clipped: String = message.chars().take(512).collect();
        let now = now_f64();
        let jid = g.jobs[idx]
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        g.jobs[idx]["state"] = json!(state);
        g.jobs[idx]["message"] = json!(clipped);
        g.jobs[idx]["updated"] = json!(now);
        g.jobs[idx]["finished"] = json!(now);
        let mut job_copy = g.jobs[idx].clone();
        self.clean_job_dir(&mut job_copy);
        g.jobs[idx] = job_copy;
        if matches!(state, "failed" | "needs_attention") {
            push_notice(&mut g.notices, &clipped, Some(&jid));
        }
        g.upload_tickets.retain(|_, t| t.job_id != jid);
    }

    pub fn action(&self, path: &str, body: &Value) -> Result<Value, QueueError> {
        if path.contains("/backups/") {
            let act = path.rsplit('/').next().unwrap_or("");
            let _guard = self
                .activity_lock
                .try_lock()
                .map_err(|_| QueueError::new("任务执行中，请稍后管理备份"))?;
            let res = self.backups.action(act, body).map_err(|e| {
                if act == "prune" {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    self.set_backup_warning_locked(&mut g, &e);
                }
                QueueError::new(e)
            })?;
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .backup_warning = None;
            return Ok(res);
        }
        if path.ends_with("/records-delete") {
            return self.delete_records(body);
        }
        if path.ends_with("/preflight") {
            return self.preflight(body);
        }
        if path.ends_with("/chunk") {
            return self.chunk_base64(body);
        }
        if path.ends_with("/finish") {
            return self.finish(body);
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if path.ends_with("/cancel") {
            let id = body
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| QueueError::new("任务标识无效"))?;
            validate_job_id(id)?;
            let idx = g
                .jobs
                .iter()
                .position(|j| j.get("id").and_then(Value::as_str) == Some(id))
                .ok_or_else(|| QueueError::new("任务不存在"))?;
            let st = g.jobs[idx]
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("");
            if TERMINAL_STATES.contains(&st) {
                return Ok(json!({"job": g.jobs[idx]}));
            }
            if g.active_job_id.as_deref() == Some(id) {
                g.jobs[idx]["cancel_requested"] = json!(true);
                g.jobs[idx]["message"] = json!("正在取消，请等待清理");
                self.save_locked(&mut g)?;
            } else {
                self.end_job_locked(&mut g, idx, "cancelled", "任务已取消，文件已清理");
            }
            self.wake.notify_one();
            let result = g
                .jobs
                .iter()
                .find(|j| j["id"] == id)
                .cloned()
                .unwrap_or_else(|| json!({"id":id,"state":"cancelled"}));
            return Ok(json!({"job": result}));
        }
        if path.ends_with("/ack") {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            for n in &mut g.notices {
                if n.get("id").and_then(Value::as_str) == Some(id) {
                    n["acked"] = json!(true);
                }
            }
            self.save_locked(&mut g)?;
            return Ok(json!({"ok": true}));
        }
        if path.ends_with("/settings") {
            let mut candidate = g.config.clone();
            if let Some(names) = body.get("device_names") {
                let obj = names
                    .as_object()
                    .filter(|m| m.len() <= 16)
                    .ok_or_else(|| QueueError::new("设备备注格式无效"))?;
                for (ident, val) in obj {
                    let s = val
                        .as_str()
                        .filter(|s| s.chars().count() <= 80)
                        .ok_or_else(|| QueueError::new("设备备注或身份无效"))?;
                    let row = candidate
                        .devices
                        .iter_mut()
                        .find(|r| r.id == *ident)
                        .ok_or_else(|| QueueError::new("设备备注或身份无效"))?;
                    row.alias = s.trim().to_string();
                }
            }
            if let Some(v) = body.get("max_ipa_mb") {
                let n = v
                    .as_u64()
                    .filter(|n| (16..=4096).contains(n))
                    .ok_or_else(|| QueueError::new("设置值超出允许范围"))?;
                candidate.max_ipa_mb = n;
            }
            if let Some(v) = body.get("queue_ttl_hours") {
                let n = v
                    .as_u64()
                    .filter(|n| (1..=24).contains(n))
                    .ok_or_else(|| QueueError::new("设置值超出允许范围"))?;
                candidate.queue_ttl_hours = n;
            }
            if let Some(v) = body.get("default_device_name") {
                let s = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.chars().count() <= 80)
                    .ok_or_else(|| QueueError::new("设备名称无效"))?;
                candidate.default_device_name = s.to_string();
            }
            g.config = candidate;
            self.save_locked(&mut g)?;
            drop(g);
            return Ok(self.public(&HashMap::new()));
        }
        Err(QueueError::new("未知操作"))
    }

    fn delete_records(&self, body: &Value) -> Result<Value, QueueError> {
        let all = body.get("all").and_then(Value::as_bool).unwrap_or(false);
        let ids: Vec<String> = body
            .get("ids")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if ids.len() > 200 {
            return Err(QueueError::new("记录选择无效"));
        }
        let _guard = self
            .activity_lock
            .try_lock()
            .map_err(|_| QueueError::new("任务执行中，请稍后清理记录"))?;
        let chosen: HashSet<String> = ids.into_iter().collect();

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            crate::inventory::Inventory::migrate(&self.data_dir, &g.jobs)
                .map_err(QueueError::new)?;
            let lock_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .open(self.data_dir.join(".renew-log.lock"))
                .ok();
            if let Some(ref f) = lock_file {
                let _ = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
            }

            let mut removed_jobs = HashSet::new();
            for j in &g.jobs {
                let st = j.get("state").and_then(Value::as_str).unwrap_or("");
                let jid = j.get("id").and_then(Value::as_str).unwrap_or("");
                if TERMINAL_STATES.contains(&st)
                    && (all || chosen.contains(&format!("install:{jid}")))
                {
                    removed_jobs.insert(jid.to_string());
                }
            }

            // 清理 renew.log 块
            let log_path = self.data_dir.join("renew.log");
            let blocks = read_renewal_blocks(&log_path);
            let kept: Vec<Vec<String>> = blocks
                .iter()
                .filter(|blk| {
                    let has_res = blk
                        .iter()
                        .any(|l| l.starts_with("result:") || l.starts_with("esito:"));
                    let id = format!("renew:{}", hex::encode(Sha256::digest(blk[0].as_bytes())));
                    !(has_res && (all || chosen.contains(&id)))
                })
                .cloned()
                .collect();
            if kept.len() != blocks.len() {
                let joined: String = kept.into_iter().flatten().collect();
                let _ = atomic_write_private(&log_path, joined.as_bytes());
            }

            // 清理 activities.json
            let acts: Vec<Value> = fs::read_to_string(&self.activities_file)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            let kept_acts: Vec<Value> = acts
                .into_iter()
                .filter(|r| {
                    let aid = r.get("id").and_then(Value::as_str).unwrap_or("");
                    !(all || chosen.contains(aid))
                })
                .collect();
            let _ = atomic_write_json(&self.activities_file, &kept_acts);

            g.jobs.retain(|j| {
                !j.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| removed_jobs.contains(id))
            });
            g.notices.retain(|n| {
                !n.get("job")
                    .and_then(Value::as_str)
                    .is_some_and(|id| removed_jobs.contains(id))
            });
            self.save_locked(&mut g)?;
        }
        Ok(self.public(&HashMap::new()))
    }

    pub fn reap(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_f64();
        let mut to_end: Vec<(usize, &'static str, &'static str)> = Vec::new();
        for (idx, j) in g.jobs.iter().enumerate() {
            let st = j.get("state").and_then(Value::as_str).unwrap_or("");
            let updated = j.get("updated").and_then(Value::as_f64).unwrap_or(0.0);
            let expires = j.get("expires").and_then(Value::as_f64).unwrap_or(f64::MAX);
            if st == "uploading" && now - updated > 600.0 {
                to_end.push((idx, "cancelled", "上传连接中断或超时，文件已清理"));
            } else if st == "waiting" && now > expires {
                to_end.push((
                    idx,
                    "expired",
                    "等待设备超时，IPA 已删除；需要安装时请重新上传",
                ));
            }
        }
        // Hold the same mutex throughout; do not reorder until all marks are applied.
        if !to_end.is_empty() {
            for (idx, st, msg) in to_end {
                self.mark_ended_locked(&mut g, idx, st, msg);
            }
            let _ = self.save_locked(&mut g);
        }
    }

    fn extract_job_ipa(
        &self,
        job_id: &str,
        expanded_bytes: u64,
        reserve_mb: u64,
    ) -> Result<PathBuf, QueueError> {
        let dir = self.temp.join(job_id);
        let ipa = dir.join("original.ipa");
        let out = dir.join("extracted");
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).map_err(|e| QueueError::new(format!("创建解压目录失败: {e}")))?;
        let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o700));
        let meta = inspect_ipa(&ipa, expanded_bytes.saturating_add(MIB))?;
        let root_rel = meta
            .get("root")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("IPA 主目录缺失"))?
            .to_string();

        let f = File::open(&ipa).map_err(|_| QueueError::new("无法打开 IPA"))?;
        let mut archive = zip::ZipArchive::new(f).map_err(|_| QueueError::new("IPA 解压失败"))?;
        let mut buf = vec![0u8; 262_144];
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|_| QueueError::new("IPA 条目损坏"))?;
            let rel = entry.name().to_string();
            if !is_safe_zip_name(&rel) {
                return Err(QueueError::new("IPA 包含非法路径"));
            }
            let dest = out.join(&rel);
            if entry.is_dir() {
                fs::create_dir_all(&dest).map_err(|_| QueueError::new("创建目录失败"))?;
                continue;
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|_| QueueError::new("创建父目录失败"))?;
            }
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dest)
                .map_err(|_| QueueError::new("写入解压文件失败"))?;
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|_| QueueError::new("读取 IPA 内容失败"))?;
                if n == 0 {
                    break;
                }
                if self.is_cancel_requested(job_id) {
                    return Err(QueueError::new("任务已取消"));
                }
                if disk_free_bytes(&self.root).unwrap_or(0) < reserve_mb * MIB + n as u64 {
                    return Err(QueueError::new("解压时磁盘空间不足"));
                }
                dst.write_all(&buf[..n])
                    .map_err(|_| QueueError::new("写入磁盘失败"))?;
            }
            let exec = entry.unix_mode().unwrap_or(0) & 0o111 != 0;
            let _ = fs::set_permissions(
                &dest,
                fs::Permissions::from_mode(if exec { 0o755 } else { 0o600 }),
            );
        }
        // 解压成功后立即删除本任务目录的 original.ipa 释放 NVMe 峰值空间（多设备硬链接 sibling 不受影响）
        let _ = fs::remove_file(&ipa);
        Ok(out.join(root_rel))
    }

    fn is_cancel_requested(&self, job_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .jobs
            .iter()
            .find(|j| j.get("id").and_then(Value::as_str) == Some(job_id))
            .and_then(|j| j.get("cancel_requested"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// 进程内执行一轮等待中的 IPA 安装任务（由后台 worker 驱动）。
    pub async fn tick_once(
        self: &Arc<Self>,
        external_cooldown: f64,
        on_after_install: &(impl Fn() + Send + Sync),
    ) {
        self.reap();
        let next_job = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_f64();
            if now < g.config.retry_after.max(external_cooldown) {
                None
            } else {
                g.jobs
                    .iter()
                    .find(|j| {
                        j.get("state").and_then(Value::as_str) == Some("waiting")
                            && now >= j.get("next_attempt").and_then(Value::as_f64).unwrap_or(0.0)
                    })
                    .cloned()
            }
        };
        let Some(job) = next_job else {
            return;
        };
        let job_id = job
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Ok(_activity) = self.activity_lock.try_lock() else {
            return;
        };

        // 检查已保存 Apple 账号
        let account = crate::apple::read_account(&self.data_dir);
        let Some(acc) = account.filter(|a| !a.password.is_empty() && a.team_id.is_some()) else {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            push_notice(
                &mut g.notices,
                "安装等待账户授权：请在页面登录并保存密码",
                Some(&job_id),
            );
            let _ = self.save_locked(&mut g);
            return;
        };
        let team_id = acc.team_id.clone().unwrap();

        // 解析目标设备路由
        let mut target_addr: Option<SocketAddr> = None;
        let mut target_opts = ConnectOptions::default();
        let mut probed_device: Option<Value> = None;

        if let Some(target_val) = job.get("target") {
            let tid = target_val.get("id").and_then(Value::as_str).unwrap_or("");
            let expected_udid = target_val
                .get("udid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let current = self.devices_snapshot().into_iter().find(|r| r.id == tid);
            let addresses: Vec<String> = current
                .as_ref()
                .map(|r| r.addresses.clone())
                .unwrap_or_else(|| {
                    target_val
                        .get("addresses")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default()
                });
            let pairing = current
                .as_ref()
                .and_then(|r| r.pairing.clone())
                .or_else(|| {
                    target_val
                        .get("pairing")
                        .and_then(Value::as_str)
                        .map(String::from)
                });

            for addr_str in addresses {
                let Ok(sock) = addr_str.parse::<SocketAddr>() else {
                    continue;
                };
                let opts = ConnectOptions {
                    pairing_file: pairing.clone(),
                    expected_udid: Some(expected_udid.clone()),
                    strict_target: true,
                };
                if let Ok(Ok(dev)) = tokio::time::timeout(
                    Duration::from_secs(25),
                    crate::manager::probe_device_inproc(sock, &opts),
                )
                .await
                {
                    if dev.get("udid").and_then(Value::as_str) == Some(expected_udid.as_str()) {
                        target_addr = Some(sock);
                        target_opts = opts;
                        probed_device = Some(dev);
                        break;
                    }
                }
            }
            if probed_device.is_none() {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(j) = g
                    .jobs
                    .iter_mut()
                    .find(|j| j.get("id").and_then(Value::as_str) == Some(job_id.as_str()))
                {
                    j["next_attempt"] = json!(now_f64() + 120.0);
                    j["message"] = json!("等待所选设备上线；其他设备的任务继续执行");
                    let _ = self.save_locked(&mut g);
                }
                return;
            }
        }

        // 进入 connecting 状态并检查空间
        let (expanded_bytes, reserve_mb, meta) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(idx) = g
                .jobs
                .iter()
                .position(|j| j.get("id").and_then(Value::as_str) == Some(job_id.as_str()))
            else {
                return;
            };
            let st = g.jobs[idx]
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("");
            let exp = g.jobs[idx]
                .get("expires")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if st != "waiting" || now_f64() > exp {
                return;
            }
            let meta = g.jobs[idx]["metadata"].clone();
            let expanded = meta
                .get("expanded_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if self.free_for_locked(&g, Some(&job_id)) < (expanded + 64 * MIB) as i64 {
                self.end_job_locked(&mut g, idx, "failed", "安装前磁盘空间不足，IPA 已清理");
                return;
            }
            g.active_job_id = Some(job_id.clone());
            g.jobs[idx]["state"] = json!("connecting");
            g.jobs[idx]["message"] = json!("连接设备");
            g.jobs[idx]["updated"] = json!(now_f64());
            let _ = self.save_locked(&mut g);
            (expanded, g.config.reserve_mb, meta)
        };

        let me_for_cb = self.clone();
        let jid_for_cb = job_id.clone();
        let run_result: Result<(Value, Value), QueueError> = async {
            let device = match probed_device {
                Some(d) => d,
                None => crate::manager::device_info_inproc(target_addr, &target_opts)
                    .await
                    .map_err(|e| {
                        let msg = error_message_for_code(&e).unwrap_or(&e).to_string();
                        QueueError::with_code(msg, e)
                    })?,
            };
            let udid = device.get("udid").and_then(Value::as_str).unwrap_or("");
            if udid.is_empty() {
                return Err(QueueError::new("设备身份无法确认，请检查配对"));
            }
            let dev_os = device.get("os").and_then(Value::as_str).unwrap_or("0");
            let min_os = meta.get("minimum_os").and_then(Value::as_str).unwrap_or("0");
            if version_tuple(dev_os)? < version_tuple(min_os)? {
                return Err(QueueError::new("IPA 要求的系统版本高于当前设备"));
            }
            let base_bundle_id = meta.get("bundle_id").and_then(Value::as_str).unwrap_or("");
            let mut target_bundle_id = base_bundle_id.to_string();
            let mut previous = crate::manager::verify_inproc(target_addr, &target_opts, base_bundle_id)
                .await
                .map_err(|e| {
                    let msg = error_message_for_code(&e).unwrap_or(&e).to_string();
                    QueueError::with_code(msg, e)
                })?;
            if previous.is_none() {
                let candidate = format!("{base_bundle_id}.{team_id}");
                previous = crate::manager::verify_inproc(target_addr, &target_opts, &candidate)
                    .await
                    .map_err(|e| {
                        let msg = error_message_for_code(&e).unwrap_or(&e).to_string();
                        QueueError::with_code(msg, e)
                    })?;
                if previous.is_some() {
                    target_bundle_id = candidate;
                }
            }
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(j) = g
                    .jobs
                    .iter_mut()
                    .find(|j| j.get("id").and_then(Value::as_str) == Some(job_id.as_str()))
                {
                    j["previous_app"] = previous.clone().unwrap_or(Value::Null);
                    j["target_bundle_id"] = json!(target_bundle_id);
                    j["signing_team"] = json!(team_id);
                }
                let _ = self.save_locked(&mut g);
            }

            let me_ext = self.clone();
            let jid_ext = job_id.clone();
            let bundle_dir = tokio::task::spawn_blocking(move || {
                me_ext.extract_job_ipa(&jid_ext, expanded_bytes, reserve_mb)
            })
            .await
            .map_err(|_| QueueError::new("解压线程异常退出"))??;

            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.config.retry_after = now_f64() + 21600.0;
                if self.save_locked(&mut g).is_err(){
                    g.config.retry_after=0.;
                    return Err(QueueError::new("签名保护状态无法保存，已停止安装"));
                }
            }

            let bundle_str = bundle_dir.to_string_lossy().into_owned();
            let last_progress = Arc::new(AtomicU64::new(now_secs()));
            let last_pct = Arc::new(AtomicU64::new(u64::MAX));
            let cur_stage = Arc::new(Mutex::new("connecting".to_string()));

            let lp_cb = last_progress.clone();
            let pct_cb = last_pct.clone();
            let stage_cb = cur_stage.clone();

            let install_fut = crate::manager::install_bundle_inproc(
                target_addr,
                &target_opts,
                Some(&team_id),
                &bundle_str,
                move |ev| {
                    lp_cb.store(now_secs(), Ordering::Relaxed);
                    match ev.get("event").and_then(Value::as_str) {
                        Some("progress") => {
                            let Some(pct) = ev.get("percent").and_then(Value::as_u64) else {
                                return;
                            };
                            let clamped = pct.min(100);
                            if pct_cb.swap(clamped, Ordering::Relaxed) == clamped {
                                return;
                            }
                            let mut g = me_for_cb.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(j) = g
                                .jobs
                                .iter_mut()
                                .find(|j| j.get("id").and_then(Value::as_str) == Some(jid_for_cb.as_str()))
                            {
                                j["progress"] = json!(clamped);
                                j["updated"] = json!(now_f64());
                            }
                        }
                        Some("stage") => {
                            if let Some(st) = ev.get("stage").and_then(Value::as_str) {
                                if let Ok(mut sg) = stage_cb.lock() {
                                    *sg = st.to_string();
                                }
                                let msg = match st {
                                    "connecting" => "连接设备",
                                    "signing" => "正在签名",
                                    "installing" => "正在安装",
                                    "verifying" => "核对设备上的应用版本",
                                    _ => "",
                                };
                                if !msg.is_empty() {
                                    let mut g = me_for_cb.inner.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(j) = g
                                        .jobs
                                        .iter_mut()
                                        .find(|j| j.get("id").and_then(Value::as_str) == Some(jid_for_cb.as_str()))
                                    {
                                        j["state"] = json!(st);
                                        j["message"] = json!(msg);
                                        j["updated"] = json!(now_f64());
                                        let _ = me_for_cb.save_locked(&mut g);
                                    }
                                }
                            }
                        }
                        Some("info") => {
                            let detail = ev.get("detail").and_then(Value::as_str).unwrap_or("");
                            let msg = match detail {
                                "enabling_increased_memory_limit" => "正在启用大内存权限（INCREASED_MEMORY_LIMIT）",
                                "increased_memory_limit_granted" => "已取得大内存权限，正在签名",
                                _ => "",
                            };
                            if !msg.is_empty() {
                                let mut g = me_for_cb.inner.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(j) = g
                                    .jobs
                                    .iter_mut()
                                    .find(|j| j.get("id").and_then(Value::as_str) == Some(jid_for_cb.as_str()))
                                {
                                    j["message"] = json!(msg);
                                    j["updated"] = json!(now_f64());
                                }
                            }
                        }
                        _ => {}
                    }
                },
            );

            // 无进展心跳看门狗：只要传输/签名持续推进就不设硬上限；仅在长时间无进展或用户取消时中止
            let me_wd = self.clone();
            let jid_wd = job_id.clone();
            let watchdog_fut = async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if me_wd.is_cancel_requested(&jid_wd) {
                        return Err(QueueError::with_code("任务已取消", "cancelled"));
                    }
                    let idle = now_secs().saturating_sub(last_progress.load(Ordering::Relaxed));
                    let stage = cur_stage
                        .lock()
                        .map(|s| s.clone())
                        .unwrap_or_else(|_| "installing".into());
                    let limit = if stage == "connecting" { 120 } else { 300 };
                    if idle >= limit {
                        return Err(QueueError::with_code(
                            "传输或设备安装长时间无进展，已安全中止；请检查设备解锁与网络连接",
                            "device_installation_failed",
                        ));
                    }
                }
            };

            let installed = tokio::select! {
                res = install_fut => res.map_err(|e| {
                    let friendly = error_message_for_code(&e)
                        .map(String::from)
                        .unwrap_or_else(|| {
                            if let Some(ac) = crate::apple::failure_code(&e) {
                                format!("Apple 签名失败，错误码 {ac}")
                            } else {
                                "签名或安装失败：请检查账户授权、证书额度、应用权限及设备连接".into()
                            }
                        });
                    QueueError::with_code(friendly, e)
                })?,
                wd_err = watchdog_fut => {
                    return wd_err;
                }
            };

            let actual = installed["app"].clone();
            let actual_team = installed.get("team").and_then(Value::as_str).unwrap_or("");
            if actual_team != team_id {
                return Err(QueueError::new("签名账户与任务预期不一致，请核对设备上的安装结果"));
            }
            let expected_bid = if previous.is_none()
                && actual.get("bundle_id").and_then(Value::as_str)
                    == Some(&format!("{base_bundle_id}.{team_id}"))
            {
                format!("{base_bundle_id}.{team_id}")
            } else {
                target_bundle_id
            };
            if actual.get("bundle_id").and_then(Value::as_str) != Some(expected_bid.as_str())
                || actual.get("version") != meta.get("version")
                || actual.get("build") != meta.get("build")
            {
                return Err(QueueError::new("设备上的应用版本与上传文件不一致，请核对"));
            }
            Ok((device, installed))
        }
        .await;

        let succeeded = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.active_job_id = None;
            let idx_opt = g
                .jobs
                .iter()
                .position(|j| j.get("id").and_then(Value::as_str) == Some(job_id.as_str()));
            if let Some(idx) = idx_opt {
                match run_result {
                    Ok((device, installed)) => {
                        g.jobs[idx]["verified_app"] = installed["app"].clone();
                        g.jobs[idx]["signing_team"] = installed["team"].clone();
                        g.jobs[idx]["signed_members"] = installed["signed_members"].clone();
                        let mut receipt = g.jobs[idx].clone();
                        receipt["state"] = json!("installed");
                        receipt["finished"] = json!(now_secs());
                        if let Err(e) =
                            crate::inventory::Inventory::migrate(&self.data_dir, &[receipt])
                        {
                            push_notice(
                                &mut g.notices,
                                &format!("安装已完成，受管应用台账待重试：{e}"),
                                Some(&job_id),
                            );
                        }
                        // Only a checked box on this job can opt a newly verified app in.
                        if g.jobs[idx]["monitor_jit"] == true {
                            let id = g.jobs[idx]["target"]["id"].as_str().unwrap_or("");
                            let verified = installed["app"]["bundle_id"].as_str().unwrap_or("");
                            let same = g
                                .config
                                .devices
                                .iter()
                                .any(|d| d.id == id && device["udid"] == d.udid);
                            if !same
                                || verified.is_empty()
                                || self
                                    .auto_jit
                                    .configure(
                                        crate::auto_jit::Key::new(id, verified),
                                        &team_id,
                                        crate::auto_jit::Mode::Monitor,
                                    )
                                    .is_err()
                            {
                                push_notice(
                                    &mut g.notices,
                                    "安装已完成，未能启用自动 JIT，请在应用清单中设置",
                                    Some(&job_id),
                                );
                            }
                        }
                        g.config.retry_after = 0.0;
                        let note = if g.config.devices.iter().any(|d| device["udid"] == d.udid) {
                            "已安装并核对版本，将按该设备的规则检查签名"
                        } else {
                            "已安装并核对版本，请先识别设备以启用续签"
                        };
                        self.end_job_locked(&mut g, idx, "installed", note);
                        true
                    }
                    Err(e) => {
                        let st = g.jobs[idx]
                            .get("state")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let code = e.code.as_deref().unwrap_or("operation_failed");
                        if matches!(
                            code,
                            "device_connection_failed"
                                | "device_installation_failed"
                                | "code_signing_failed"
                                | "installed_app_not_found"
                        ) || matches!(st.as_str(), "installing" | "verifying")
                        {
                            g.config.retry_after = 0.0;
                        }
                        let uncertain = matches!(st.as_str(), "installing" | "verifying")
                            || g.jobs[idx]
                                .get("cancel_requested")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                        g.jobs[idx]["error_code"] = json!(code);
                        g.jobs[idx]["failure_stage"] = json!(st);
                        self.end_job_locked(
                            &mut g,
                            idx,
                            if uncertain {
                                "needs_attention"
                            } else {
                                "failed"
                            },
                            &e.message,
                        );
                        false
                    }
                }
            } else {
                false
            }
        };

        if succeeded {
            on_after_install();
        }
    }
}

fn validate_job_id(id: &str) -> Result<(), QueueError> {
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(QueueError::new("任务标识无效"));
    }
    Ok(())
}

fn push_notice(notices: &mut Vec<Value>, msg: &str, job_id: Option<&str>) {
    if notices.iter().any(|n| {
        n.get("acked").and_then(Value::as_bool) != Some(true)
            && n.get("message").and_then(Value::as_str) == Some(msg)
    }) {
        return;
    }
    notices.push(json!({
        "id": uuid::Uuid::new_v4().simple().to_string(),
        "time": now_f64(),
        "message": msg.chars().take(512).collect::<String>(),
        "job": job_id,
        "acked": false,
    }));
}

fn safe_remove_child(root: &Path, child: &Path) -> Result<(), String> {
    if fs::symlink_metadata(child)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        fs::remove_file(child).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let root_c = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let parent_c = child
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or("invalid parent")?;
    if parent_c != root_c {
        return Err("refusing to delete outside temporary root".into());
    }
    if child.is_dir() {
        fs::remove_dir_all(child).map_err(|e| e.to_string())
    } else if child.exists() {
        fs::remove_file(child).map_err(|e| e.to_string())
    } else {
        Ok(())
    }
}

pub fn redact_emails(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| {
        c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '\''
    }) {
        if let Some(at) = token.find('@') {
            if at > 0 && token[at + 1..].contains('.') {
                let trailing = token
                    .chars()
                    .rev()
                    .take_while(|c| {
                        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']')
                    })
                    .collect::<String>();
                let tail: String = trailing.chars().rev().collect();
                out.push_str("[账户]");
                out.push_str(&tail);
                continue;
            }
        }
        out.push_str(token);
    }
    out
}

fn read_renewal_blocks(path: &Path) -> Vec<Vec<String>> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut blocks: Vec<Vec<String>> = Vec::new();
    for line in raw.split_inclusive('\n') {
        if line.starts_with("=== ") {
            blocks.push(vec![line.to_string()]);
        } else if let Some(last) = blocks.last_mut() {
            last.push(line.to_string());
        }
    }
    blocks
}

fn parse_renewal_records(path: &Path) -> Vec<Value> {
    let blocks = read_renewal_blocks(path);
    let mut rows = Vec::new();
    for block in blocks {
        let results: Vec<&String> = block
            .iter()
            .filter(|x| x.starts_with("result:") || x.starts_with("esito:"))
            .collect();
        let Some(last_res) = results.last() else {
            continue;
        };
        let ok = last_res
            .split_once(':')
            .map(|(_, v)| v.trim() == "0")
            .unwrap_or(false);
        let count = block
            .iter()
            .filter(|x| {
                x.contains("installed on the phone") || x.contains("installato sul telefono")
            })
            .count();
        let diag_lines: Vec<String> = block
            .iter()
            .filter(|x| {
                let low = x.to_ascii_lowercase();
                !["password", "token=", "authorization", "cookie", "x-apple-"]
                    .iter()
                    .any(|s| low.contains(s))
            })
            .map(|x| x.trim().to_string())
            .collect();
        let diagnostic = if ok {
            String::new()
        } else {
            let tail = if diag_lines.len() > 80 {
                &diag_lines[diag_lines.len() - 80..]
            } else {
                &diag_lines[..]
            };
            let joined = redact_emails(&tail.join("\n"));
            if joined.chars().count() > 8000 {
                joined.chars().skip(joined.chars().count() - 8000).collect()
            } else {
                joined
            }
        };
        let code = crate::apple::failure_code(&diagnostic).or_else(|| {
            [
                "profile_cleanup_precheck_failed",
                "profile_cleanup_failed_restored",
                "profile_cleanup_restore_required",
            ]
            .into_iter()
            .find(|c| diagnostic.contains(c))
            .map(String::from)
        });
        let id = format!("renew:{}", hex::encode(Sha256::digest(block[0].as_bytes())));
        let when = block[0].trim_start_matches("=== ").trim().to_string();
        let summary = if ok {
            if count > 0 {
                format!("已续签 {count} 个应用")
            } else {
                "检查完成，无需续签".into()
            }
        } else if let Some(ref c) = code {
            format!("续签失败 · 错误码 {c}")
        } else {
            "续签失败，请查看诊断详情".into()
        };
        rows.push(json!({
            "id": id,
            "when": when,
            "ok": ok,
            "diagnostic": diagnostic,
            "error_code": code,
            "summary": summary,
        }));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_tuple_compares_cleanly() {
        assert!(version_tuple("27.0").unwrap() > version_tuple("26.4").unwrap());
        assert_eq!(version_tuple("17").unwrap(), (17, 0, 0));
    }

    #[test]
    fn existing_manager_json_deserializes_cleanly() {
        let sample = r#"{
            "config": {
                "max_ipa_mb": 512,
                "reserve_mb": 512,
                "queue_ttl_hours": 12,
                "default_device_name": "已配对设备",
                "account_ref": "saved-default",
                "network_mode": "manual",
                "device_port": 49152,
                "device_address": "10.0.0.42:49152",
                "retry_after": 0,
                "devices": [{
                    "id": "1234567890abcdef12345678",
                    "udid": "00008130-TESTUDID",
                    "addresses": ["192.168.1.42:49152", "10.0.0.42:49152"],
                    "name": "test-tablet",
                    "model": "iPad16,2",
                    "os": "27.0",
                    "last_seen": 1796493279,
                    "pairing": "/opt/altkeeper/data/rp-pairing.plist",
                    "name_source": "router",
                    "alias": ""
                }],
                "default_device_id": "1234567890abcdef12345678"
            },
            "device": {},
            "jobs": [],
            "notices": []
        }"#;
        let parsed: ManagerDiskState = serde_json::from_str(sample).unwrap();
        assert_eq!(parsed.config.max_ipa_mb, 512);
        assert_eq!(parsed.config.devices.len(), 1);
        assert_eq!(parsed.config.devices[0].model, "iPad16,2");
    }

    #[test]
    fn redact_emails_masks_addresses() {
        let s = "failed for user@example.com, code 123";
        assert_eq!(redact_emails(s), "failed for [账户], code 123");
    }

    #[test]
    fn stream_upload_preflight_ticket_and_raw_chunks() {
        let dir = std::env::temp_dir().join(format!("airdock-qtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let q = InstallQueue::open(&dir, lock);
        assert_eq!(ManagerConfig::default().max_ipa_mb, 2048);

        let payload = vec![0x5Au8; (5 * MIB) as usize];
        let pre = q
            .preflight(&json!({
                "filename": "Andarium-test.ipa",
                "size": payload.len() as u64,
                "release_info": "stage2 test"
            }))
            .unwrap();
        assert_eq!(pre["stream_chunk_bytes"].as_u64(), Some(4 * MIB));
        let job_id = pre["job"]["id"].as_str().unwrap().to_string();
        let ticket = pre["upload_ticket"].as_str().unwrap().to_string();
        assert!(q.verify_upload_ticket(&ticket, &job_id));
        assert!(!q.verify_upload_ticket(&ticket, "00000000000000000000000000000000"));

        let c1 = q
            .chunk_raw(&job_id, 0, &payload[..(4 * MIB) as usize])
            .unwrap();
        assert_eq!(c1["received"].as_u64(), Some(4 * MIB));
        let retry = q
            .chunk_raw(&job_id, 0, &payload[..(4 * MIB) as usize])
            .unwrap();
        assert_eq!(retry["replayed"], true);
        assert!(q
            .chunk_raw(&job_id, 0, &vec![0u8; (4 * MIB) as usize])
            .is_err());
        assert!(q
            .chunk_raw(&job_id, 1, &payload[..(4 * MIB) as usize])
            .is_err());
        let c2 = q
            .chunk_raw(&job_id, 4 * MIB, &payload[(4 * MIB) as usize..])
            .unwrap();
        assert_eq!(c2["received"].as_u64(), Some(5 * MIB));

        let written = fs::read(
            dir.join("manager/temporary")
                .join(&job_id)
                .join("original.ipa"),
        )
        .unwrap();
        assert_eq!(written.len(), payload.len());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    fn setup() -> (PathBuf, Arc<InstallQueue>) {
        let dir = std::env::temp_dir().join(format!("airdock-q-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let q = InstallQueue::open(&dir, Arc::new(tokio::sync::Mutex::new(())));
        (dir, q)
    }
    #[test]
    fn expiring_two_jobs_never_removes_a_third_valid_upload() {
        let (dir, q) = setup();
        {
            let mut g = q.inner.lock().unwrap();
            for (id, delta) in [("a", -50.), ("b", -10.), ("c", 900.)] {
                fs::create_dir(q.temp.join(id)).unwrap();
                fs::write(q.temp.join(id).join("original.ipa"), id).unwrap();
                g.jobs
                    .push(json!({"id":id,"state":"waiting","expires":now_f64()+delta}));
            }
        }
        q.reap();
        let disk: ManagerDiskState = serde_json::from_slice(&fs::read(&q.file).unwrap()).unwrap();
        assert_eq!(disk.jobs.len(), 3);
        for j in &disk.jobs {
            let id = j["id"].as_str().unwrap();
            let survives = id == "c";
            assert_eq!(q.temp.join(id).join("original.ipa").exists(), survives);
            assert_eq!(j["state"], if survives { "waiting" } else { "expired" });
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn preserve_new_completions_when_history_is_full() {
        let (dir, q) = setup();
        let mut g = q.inner.lock().unwrap();
        g.jobs.push(json!({"state":"waiting","id":"new"}));
        for i in (0..100).rev() {
            g.jobs
                .push(json!({"id":i.to_string(),"state":"installed","finished":i+1}));
        }
        q.end_job_locked(&mut g, 0, "installed", "verified");
        assert_eq!(g.jobs.len(), 100);
        assert_eq!(g.jobs[0]["id"], "new");
        assert!(!g.jobs.iter().any(|j| j["id"] == "0"));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn cancellation_returns_the_requested_job_after_reordering() {
        let (dir, q) = setup();
        let begin = || {
            q.preflight(&json!({"filename":"file.ipa","size":512}))
                .unwrap()
        };
        let first = begin();
        let second = begin();
        let id = first["job"]["id"].as_str().unwrap();
        let value = q.action("manager/cancel", &json!({"id":id})).unwrap();
        assert_eq!(value["job"]["id"], id);
        assert_eq!(value["job"]["state"], "cancelled");
        assert!(!q.verify_upload_ticket(first["upload_ticket"].as_str().unwrap(), id));
        assert!(q.temp.join(second["job"]["id"].as_str().unwrap()).exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
