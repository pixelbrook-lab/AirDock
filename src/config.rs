//! AirDock 统一配置、UCI 读取、凭据解析与安全原子文件原语。
//!
//! 路径兼容原则：
//! - 优先使用 `/etc/config/airdock`、`/etc/airdock/credentials.json`、`/opt/airdock`；
//! - 若软路由上仍使用旧版 `/opt/altkeeper` 布局（含 `native-adi/machine.qcow2` 的绝对路径 backing file），
//!   自动兼容并原位承接，避免无故搬迁导致本地 ADI 失联或触发 2FA。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DEFAULT_WEB_PORT: u16 = 8787;
pub const DEFAULT_ADI_PORT: u16 = 8791;
pub const DEFAULT_ADI_RUNTIME: &str = "/opt/akadi-vm";

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
    pub phone: Option<SocketAddr>,
    pub web_pin: Option<String>,
    pub jit_token: Option<String>,
    /// 顶层持久化根目录（如 `/opt/airdock` 或兼容原 `/opt/altkeeper`）。
    pub root_dir: PathBuf,
    /// 核心数据目录（`account.json`、`rp-pairing.plist`、`state-local/`、`signing/`、`manager/`、`profile-backups/`）。
    pub data_dir: PathBuf,
    /// 自动续签状态文件（兼容 `/opt/altkeeper/automation/automation.json`）。
    pub automation_file: PathBuf,
    /// 本地 KVM ADI 公共运行时目录（默认 `/opt/akadi-vm`，原位复用）。
    pub adi_runtime: PathBuf,
    /// 本地回环 ADI 服务端口（默认 8791，保持 provider_url = http://127.0.0.1:8791 兼容旧会话）。
    pub adi_port: u16,
    /// 是否启用进程内按需本地 KVM ADI。
    pub local_adi_enabled: bool,
    /// DDI 开发者镜像缓存目录（阶段 3 使用）。
    pub ddi_dir: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialsFile {
    #[serde(default)]
    pub web_pin: Option<String>,
    #[serde(default)]
    pub jit_token: Option<String>,
}

/// 解析极简 OpenWrt UCI `config main 'main'` 段中的 `option <k> '<v>'`。
pub fn parse_uci_main(content: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut in_main = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let first = tokens.first().map(|s| trim_uci_quotes(s)).unwrap_or("");
            let second = tokens.get(1).map(|s| trim_uci_quotes(s)).unwrap_or("");
            in_main = first == "main" || second == "main";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some(rest) = line.strip_prefix("option ") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                let k = key.trim();
                let v = trim_uci_quotes(val.trim());
                if !k.is_empty() {
                    out.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    out
}

fn trim_uci_quotes(s: &str) -> &str {
    let s = s.trim();
    if (s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')) {
        if s.len() >= 2 {
            return &s[1..s.len() - 1];
        }
    }
    s
}

/// 从环境变量、UCI 与凭据文件组装守护进程配置。
pub fn load_daemon_config(
    bind_override: Option<SocketAddr>,
    data_override: Option<PathBuf>,
    runtime_override: Option<PathBuf>,
) -> Result<DaemonConfig, String> {
    let uci_path = [
        Path::new("/etc/config/airdock"),
        Path::new("/etc/config/altkeeper"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let uci = uci_path
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|raw| parse_uci_main(&raw))
        .unwrap_or_default();

    let enabled = uci
        .get("enabled")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    let port = crate::env::var("WEB_PORT")
        .or_else(|| uci.get("port").cloned())
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(DEFAULT_WEB_PORT);

    let bind = if let Some(addr) = bind_override {
        addr
    } else {
        let host_str = crate::env::var("WEB_BIND")
            .or_else(|| uci.get("bind").cloned())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        if let Ok(sock) = host_str.parse::<SocketAddr>() {
            sock
        } else {
            let ip: IpAddr = host_str.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            SocketAddr::new(ip, port)
        }
    };

    let phone = crate::env::var("PHONE")
        .or_else(|| uci.get("phone").cloned())
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| s.trim().parse::<SocketAddr>().ok());

    let cred_path = [
        Path::new("/etc/airdock/credentials.json"),
        Path::new("/etc/altkeeper/credentials.json"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let creds: CredentialsFile = cred_path
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let web_pin = crate::env::var("WEB_PIN")
        .or(creds.web_pin)
        .filter(|s| !s.trim().is_empty());
    let jit_token = crate::env::var("JIT_TOKEN")
        .or(creds.jit_token)
        .filter(|s| !s.trim().is_empty());

    // 根目录探测：优先显式覆盖/环境变量/UCI，否则优先已有 `/opt/airdock`，其次兼容现网 `/opt/altkeeper`。
    let data_dir = if let Some(d) = data_override {
        d
    } else if let Some(d) = crate::env::var("DATA").or_else(|| uci.get("data_dir").cloned()) {
        PathBuf::from(d)
    } else if Path::new("/opt/airdock/data").is_dir() {
        PathBuf::from("/opt/airdock/data")
    } else if Path::new("/opt/altkeeper/data").is_dir() {
        PathBuf::from("/opt/altkeeper/data")
    } else {
        PathBuf::from("/opt/airdock/data")
    };

    let root_dir = data_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/opt/airdock"));

    let automation_file = if let Some(p) = std::env::var_os("AUTOMATION_STATE") {
        PathBuf::from(p)
    } else {
        root_dir.join("automation").join("automation.json")
    };

    let adi_runtime = runtime_override
        .or_else(|| crate::env::var("ADI_RUNTIME").map(PathBuf::from))
        .or_else(|| uci.get("adi_runtime").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ADI_RUNTIME));

    let adi_port = crate::env::var("ADI_PORT")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(DEFAULT_ADI_PORT);

    let mode = crate::env::var("ANISETTE_MODE");
    let local_adi_enabled = match mode.as_deref() {
        Some("local") => true,
        Some("remote") | Some("remote-windows") => false,
        _ => adi_runtime.join("runtime-manifest.json").is_file(),
    };

    let ddi_dir = crate::env::var("DDI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("ddi"));

    Ok(DaemonConfig {
        enabled,
        bind,
        phone,
        web_pin,
        jit_token,
        root_dir,
        data_dir,
        automation_file,
        adi_runtime,
        adi_port,
        local_adi_enabled,
        ddi_dir,
    })
}

/// 读取或更新 `/etc/airdock/credentials.json` 中的 `jit_token`（保持原有 `web_pin` 与 `0600` 权限）。
pub fn save_jit_token(token: &str) -> Result<PathBuf, String> {
    let target = if Path::new("/etc/airdock").is_dir()
        || !Path::new("/etc/altkeeper/credentials.json").is_file()
    {
        PathBuf::from("/etc/airdock/credentials.json")
    } else {
        PathBuf::from("/etc/altkeeper/credentials.json")
    };
    let mut creds: CredentialsFile = fs::read_to_string(&target)
        .ok()
        .or_else(|| fs::read_to_string("/etc/altkeeper/credentials.json").ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    creds.jit_token = Some(token.to_string());
    atomic_write_json(&target, &creds)?;
    Ok(target)
}

/// 生成 32 字节（64 位十六进制）密码学随机令牌（读取 `/dev/urandom`）。
pub fn generate_random_token() -> Result<String, String> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(hex::encode(buf))
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// 以 `0600` 权限原子写入私有文件（tmp -> fchmod -> write -> fsync -> rename）。
pub fn atomic_write_private(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_file_name(format!(
        ".{}.new.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("open {}: {e}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    f.write_all(content)
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync directory: {e}"))
}

pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| format!("serialize json: {e}"))?;
    atomic_write_private(path, &bytes)
}

/// 查询所在挂载点的可用字节数（基于 `libc::statvfs`）。
pub fn disk_free_bytes(path: &Path) -> Result<u64, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let target = if path.exists() {
        path
    } else {
        path.parent().unwrap_or(Path::new("/"))
    };
    let cpath = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| "invalid path for statvfs".to_string())?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(format!(
            "statvfs failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// 非阻塞单实例排他文件锁，防止同时拉起两个守护进程。
pub struct SingletonLock {
    _file: File,
}

pub fn acquire_singleton_lock(path: &Path) -> Result<SingletonLock, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir lock dir: {e}"))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open lock {}: {e}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err("another airdock daemon instance is already running".to_string());
    }
    Ok(SingletonLock { _file: file })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uci_extracts_main_options() {
        let sample = r#"
# comment
config main 'main'
    option enabled '1'
    option bind '192.168.1.1'
    option phone '10.0.0.42:49152'

config other 'extra'
    option bind '0.0.0.0'
"#;
        let map = parse_uci_main(sample);
        assert_eq!(map.get("enabled").map(String::as_str), Some("1"));
        assert_eq!(map.get("bind").map(String::as_str), Some("192.168.1.1"));
        assert_eq!(
            map.get("phone").map(String::as_str),
            Some("10.0.0.42:49152")
        );
    }

    #[test]
    fn atomic_write_and_disk_free_work() {
        let dir = std::env::temp_dir().join(format!("airdock-cfg-{}", std::process::id()));
        let file = dir.join("test.json");
        atomic_write_json(&file, &serde_json::json!({"ok": true})).unwrap();
        let meta = fs::metadata(&file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(disk_free_bytes(&dir).unwrap() > 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
