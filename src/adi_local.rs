//! 进程内本地 KVM ADI 认证提供器（取代原常驻 Python `local_server.py` + `vm_backend.py`）。
//!
//! 设计与现网零中断兼容契约：
//! 1. **严禁修改 virtio-serial 端口名**：`/opt/akadi-vm/initramfs` 内部 Guest 脚本硬编码了
//!    `org.altkeeper.adi`，此处必须严格保留 `name=org.altkeeper.adi`；
//! 2. **严禁破坏 `machine.qcow2` backing file**：现有 `machine.qcow2` 已存在时直接原位使用；
//! 3. **保持逻辑 `provider_url == http://127.0.0.1:8791`**：在进程内提供极轻量回环 HTTP 接口，
//!    无缝兼容现有 `state-local/developer-session.json`（升级后免登录、免 2FA）与 CLI 子命令；
//! 4. **按需拉起 + 30 秒空闲自动 `Q\n` 退出**：空闲时 QEMU 不运行，零额外常驻进程、零 256 MiB 占用；
//! 5. **Guest 无网卡、不接触 Apple 密码**：所有与 Apple GSA 的 HTTPS 通信由宿主校验 `apple-root.cer` 执行。

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Certificate;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::atomic_write_private;

pub const CLIENT_INFO: &str =
    "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>";
pub const BAG_CLIENT_INFO: &str =
    "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const USER_AGENT: &str = "akd/1.0 CFNetwork/808.1.4";
/// Guest initramfs 硬编码端口名，严禁随项目改名变更！
pub const VIRTIO_PORT_NAME: &str = "org.altkeeper.adi";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityFile {
    identifier: String,
    token: String,
    #[serde(default = "default_routing")]
    routing: String,
}

fn default_routing() -> String {
    "17106176".to_string()
}

#[derive(Debug, Deserialize)]
struct RuntimeManifest {
    golden_filename: String,
    golden_sha256: String,
}

struct RunningVm {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

struct MachineInner {
    identity: IdentityFile,
    vm: Option<RunningVm>,
    last_used: Instant,
    bag_urls: Option<HashMap<String, String>>,
}

pub struct LocalAdiMachine {
    root: PathBuf,
    runtime: PathBuf,
    identity_file: PathBuf,
    device_uuid: String,
    lu_hex: String,
    http: reqwest::Client,
    inner: Mutex<MachineInner>,
}

impl LocalAdiMachine {
    pub fn open(data_dir: &Path, runtime_dir: &Path) -> Result<Arc<Self>, String> {
        let root = data_dir.join("native-adi");
        fs::create_dir_all(&root).map_err(|e| format!("create native-adi dir: {e}"))?;
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        let identity_file = root.join("identity.json");

        // 与旧版一致，加 state.lock 读写 identity.json 并同步 state-local/anisette_state
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(root.join("state.lock"))
            .map_err(|e| format!("open native-adi lock: {e}"))?;
        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };

        let identity: IdentityFile = if identity_file.is_file() {
            let raw = fs::read_to_string(&identity_file)
                .map_err(|e| format!("read identity.json: {e}"))?;
            serde_json::from_str(&raw).map_err(|e| format!("parse identity.json: {e}"))?
        } else {
            let mut id_bytes = [0u8; 16];
            let mut tok_bytes = [0u8; 32];
            read_urandom(&mut id_bytes)?;
            read_urandom(&mut tok_bytes)?;
            let ident = IdentityFile {
                identifier: B64.encode(id_bytes),
                token: B64.encode(tok_bytes),
                routing: default_routing(),
            };
            let encoded = serde_json::to_vec(&ident).map_err(|e| e.to_string())?;
            atomic_write_private(&identity_file, &encoded)?;
            ident
        };

        let raw_id = B64
            .decode(&identity.identifier)
            .map_err(|_| "invalid native-adi identifier".to_string())?;
        if raw_id.len() != 16 {
            return Err("native-adi identifier must be 16 bytes".into());
        }
        let raw_token = B64
            .decode(&identity.token)
            .map_err(|_| "invalid native-adi token".to_string())?;
        if raw_token.len() != 32 {
            return Err("native-adi token must be 32 bytes".into());
        }

        // 同步 state-local/anisette_state（与旧版 plist 格式完全一致）
        let mut dict = plist::Dictionary::new();
        dict.insert("keychain_identifier".into(), plist::Value::Data(raw_id.clone()));
        dict.insert("adi_pb".into(), plist::Value::Data(raw_token));
        let mut plist_buf = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut plist_buf)
            .map_err(|e| format!("serialize anisette_state: {e}"))?;
        atomic_write_private(&data_dir.join("state-local").join("anisette_state"), &plist_buf)?;
        drop(lock_file);

        let uuid_arr: [u8; 16] = raw_id.clone().try_into().unwrap();
        let device_uuid = uuid::Uuid::from_bytes(uuid_arr).to_string();
        let lu_hex = hex::encode(Sha256::digest(&raw_id));

        // 仅信任 Apple 根证书（DER 格式 `/opt/akadi-vm/apple-root.cer`）
        let cert_path = runtime_dir.join("apple-root.cer");
        let cert_der = fs::read(&cert_path)
            .map_err(|e| format!("read {}: {e}", cert_path.display()))?;
        let root_cert = Certificate::from_der(&cert_der)
            .or_else(|_| Certificate::from_pem(&cert_der))
            .map_err(|e| format!("parse apple-root.cer: {e}"))?;

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(root_cert)
            .timeout(Duration::from_secs(35))
            .build()
            .map_err(|e| format!("build ADI HTTP client: {e}"))?;

        Ok(Arc::new(Self {
            root,
            runtime: runtime_dir.to_path_buf(),
            identity_file,
            device_uuid,
            lu_hex,
            http,
            inner: Mutex::new(MachineInner {
                identity,
                vm: None,
                last_used: Instant::now(),
                bag_urls: None,
            }),
        }))
    }

    pub fn shutdown(&self) {
        if let Ok(mut g) = self.inner.lock() {
            close_vm_locked(&mut g);
        }
    }

    pub fn reap_if_idle(&self) {
        if let Ok(mut g) = self.inner.lock() {
            if g.vm.is_some() && g.last_used.elapsed() > Duration::from_secs(30) {
                close_vm_locked(&mut g);
            }
        }
    }

    pub fn get_headers(&self, body: &Value) -> Result<Value, String> {
        let req_id = body.get("identifier").and_then(Value::as_str).unwrap_or("");
        let req_pb = body.get("adi_pb").and_then(Value::as_str).unwrap_or("");
        let req_sim = body.get("sim").and_then(Value::as_str).filter(|s| !s.is_empty());

        let mut g = self
            .inner
            .lock()
            .map_err(|_| "local ADI mutex poisoned".to_string())?;
        if !ct_eq(req_id.as_bytes(), g.identity.identifier.as_bytes())
            || !ct_eq(req_pb.as_bytes(), g.identity.token.as_bytes())
        {
            return Err("本地认证状态不匹配，请恢复本地认证状态".into());
        }
        g.last_used = Instant::now();
        let outcome = self.get_headers_locked(&mut g, req_sim);
        if outcome.is_err() {
            close_vm_locked(&mut g);
        }
        g.last_used = Instant::now();
        outcome
    }

    fn get_headers_locked(&self, g: &mut MachineInner, sim: Option<&str>) -> Result<Value, String> {
        self.ensure_vm_started(g)?;
        let otp = send_vm_command(g.vm.as_mut().unwrap(), "O", "O", Duration::from_secs(45))?;
        if otp.get(1).map(|s| s.is_empty()).unwrap_or(true)
            || otp.get(2).map(|s| s.is_empty()).unwrap_or(true)
        {
            self.provision_locked(g)?;
        }
        if let Some(sim_b64) = sim {
            let valid = validate_b64(sim_b64)?;
            let sync = send_vm_command(
                g.vm.as_mut().unwrap(),
                &format!("R {valid}"),
                "R",
                Duration::from_secs(45),
            )?;
            if sync.get(1).map(String::as_str) != Some("0") {
                return Err(format!(
                    "本地认证同步失败：{}",
                    sync.get(1).map(String::as_str).unwrap_or("unknown")
                ));
            }
            let md_m = sync.get(2).cloned().unwrap_or_default();
            let srm = sync.get(3).cloned().unwrap_or_default();
            let routing_num: i64 = g.identity.routing.parse().unwrap_or(17106176);
            let url = self.bag_url_locked(g, "midFinishSync")?;
            let mut req = plist::Dictionary::new();
            req.insert("srm".into(), plist::Value::String(srm));
            req.insert("X-Apple-I-MD-M".into(), plist::Value::String(md_m));
            req.insert("X-Apple-I-MD-RINF".into(), plist::Value::Integer(routing_num.into()));
            self.apple_plist(&url, Some(req), None)?;
        }
        let otp = send_vm_command(g.vm.as_mut().unwrap(), "O", "O", Duration::from_secs(45))?;
        let mid_b64 = otp.get(1).filter(|s| !s.is_empty()).ok_or("本地认证数据生成失败")?;
        let otp_b64 = otp.get(2).filter(|s| !s.is_empty()).ok_or("本地认证数据生成失败")?;
        let mid = String::from_utf8(B64.decode(mid_b64).map_err(|_| "invalid MID base64")?)
            .map_err(|_| "invalid MID utf8")?;
        let md = String::from_utf8(B64.decode(otp_b64).map_err(|_| "invalid OTP base64")?)
            .map_err(|_| "invalid OTP utf8")?;
        Ok(json!({
            "result": "Headers",
            "X-Apple-I-MD-M": mid,
            "X-Apple-I-MD": md,
            "X-Apple-I-MD-RINFO": g.identity.routing,
        }))
    }

    fn provision_locked(&self, g: &mut MachineInner) -> Result<(), String> {
        let start_url = self.bag_url_locked(g, "midStartProvisioning")?;
        let start_resp = self.apple_plist(&start_url, Some(plist::Dictionary::new()), None)?;
        let spim = plist_b64_field(&start_resp, "spim")?;
        let s_res = send_vm_command(
            g.vm.as_mut().unwrap(),
            &format!("S {spim}"),
            "S",
            Duration::from_secs(45),
        )?;
        if s_res.get(1).map(String::as_str) != Some("0") {
            return Err(format!(
                "本地机器注册开始失败：{}",
                s_res.get(1).map(String::as_str).unwrap_or("unknown")
            ));
        }
        let cpim = s_res.get(2).cloned().ok_or("missing cpim from ADI helper")?;
        let finish_url = self.bag_url_locked(g, "midFinishProvisioning")?;
        let mut req = plist::Dictionary::new();
        req.insert("cpim".into(), plist::Value::String(cpim));
        let finish_resp = self.apple_plist(&finish_url, Some(req), None)?;
        let ptm = plist_b64_field(&finish_resp, "ptm")?;
        let tk = plist_b64_field(&finish_resp, "tk")?;
        let e_res = send_vm_command(
            g.vm.as_mut().unwrap(),
            &format!("E {ptm} {tk}"),
            "E",
            Duration::from_secs(45),
        )?;
        if e_res.get(1).map(String::as_str) != Some("0") {
            return Err(format!(
                "本地机器注册保存失败：{}",
                e_res.get(1).map(String::as_str).unwrap_or("unknown")
            ));
        }
        if let Some(rinfo) = finish_resp
            .as_dictionary()
            .and_then(|d| d.get("Response"))
            .and_then(plist::Value::as_dictionary)
            .and_then(|d| d.get("X-Apple-I-MD-RINFO"))
        {
            if let Some(s) = rinfo.as_string() {
                g.identity.routing = s.to_string();
            } else if let Some(n) = rinfo.as_signed_integer() {
                g.identity.routing = n.to_string();
            }
            let encoded = serde_json::to_vec(&g.identity).map_err(|e| e.to_string())?;
            atomic_write_private(&self.identity_file, &encoded)?;
        }
        Ok(())
    }

    fn bag_url_locked(&self, g: &mut MachineInner, key: &str) -> Result<String, String> {
        if g.bag_urls.is_none() {
            let resp = self.apple_plist(
                "https://gsa.apple.com/grandslam/GsService2/lookup",
                None,
                Some(BAG_CLIENT_INFO),
            )?;
            let mut urls = HashMap::new();
            if let Some(dict) = resp
                .as_dictionary()
                .and_then(|d| d.get("urls"))
                .and_then(plist::Value::as_dictionary)
            {
                for (k, v) in dict {
                    if let Some(s) = v.as_string() {
                        urls.insert(k.clone(), s.to_string());
                    }
                }
            }
            g.bag_urls = Some(urls);
        }
        g.bag_urls
            .as_ref()
            .and_then(|m| m.get(key))
            .cloned()
            .ok_or_else(|| format!("Apple 认证服务缺少端点：{key}"))
    }

    fn apple_plist(
        &self,
        url: &str,
        body_request: Option<plist::Dictionary>,
        client_info_override: Option<&str>,
    ) -> Result<plist::Value, String> {
        let parsed = reqwest::Url::parse(url).map_err(|_| "Apple 认证服务地址无效".to_string())?;
        let host = parsed.host_str().unwrap_or("");
        if parsed.scheme() != "https" || !(host == "gsa.apple.com" || host.ends_with(".apple.com")) {
            return Err("Apple 认证服务地址无效".into());
        }
        let client = self.http.clone();
        let url_owned = url.to_string();
        let device = self.device_uuid.clone();
        let lu = self.lu_hex.clone();
        let ci = client_info_override.unwrap_or(CLIENT_INFO).to_string();

        let body_bytes = if let Some(req_dict) = body_request {
            let mut root = plist::Dictionary::new();
            root.insert("Header".into(), plist::Value::Dictionary(plist::Dictionary::new()));
            root.insert("Request".into(), plist::Value::Dictionary(req_dict));
            let mut buf = Vec::new();
            plist::Value::Dictionary(root)
                .to_writer_xml(&mut buf)
                .map_err(|e| e.to_string())?;
            Some(buf)
        } else {
            None
        };

        let raw = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let mut builder = if body_bytes.is_some() {
                    client.post(&url_owned)
                } else {
                    client.get(&url_owned)
                };
                builder = builder
                    .header("Content-Type", "text/x-xml-plist")
                    .header("Accept", "text/x-xml-plist")
                    .header("User-Agent", USER_AGENT)
                    .header("X-Mme-Client-Info", ci)
                    .header("X-Xcode-Version", "27.0 (27A5218g)")
                    .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
                    .header("X-Mme-Device-Id", device)
                    .header("X-Apple-I-MD-LU", lu);
                if let Some(b) = body_bytes {
                    builder = builder.body(b);
                }
                let resp = builder
                    .send()
                    .await
                    .map_err(|e| format!("Apple 认证请求失败: {e}"))?;
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| format!("读取 Apple 认证响应失败: {e}"))?;
                if bytes.is_empty() || bytes.len() > 1_048_576 {
                    return Err("Apple 认证服务返回异常".to_string());
                }
                Ok::<Vec<u8>, String>(bytes.to_vec())
            })
        })?;

        let value = plist::from_bytes::<plist::Value>(&raw)
            .map_err(|_| "Apple 认证服务返回格式无效".to_string())?;
        if let Some(ec) = value
            .as_dictionary()
            .and_then(|d| d.get("Response"))
            .and_then(plist::Value::as_dictionary)
            .and_then(|d| d.get("Status"))
            .and_then(plist::Value::as_dictionary)
            .and_then(|d| d.get("ec"))
            .and_then(plist::Value::as_signed_integer)
        {
            if ec != 0 {
                return Err(format!("Apple 本地机器认证错误：{ec}"));
            }
        }
        Ok(value)
    }

    fn ensure_vm_started(&self, g: &mut MachineInner) -> Result<(), String> {
        if let Some(vm) = g.vm.as_mut() {
            if vm.child.try_wait().ok().flatten().is_none() {
                return Ok(());
            }
            close_vm_locked(g);
        }
        let vm = spawn_adi_vm(&self.runtime, &self.root, &self.device_uuid)?;
        g.vm = Some(vm);
        let ready = read_vm_line(g.vm.as_mut().unwrap(), Duration::from_secs(150))?;
        if ready != "READY" {
            close_vm_locked(g);
            return Err("本地认证组件启动失败".into());
        }
        Ok(())
    }
}

fn spawn_adi_vm(runtime: &Path, state: &Path, device_uuid: &str) -> Result<RunningVm, String> {
    if !Path::new("/dev/kvm").exists() {
        return Err("本地认证版需要已启用的 KVM 硬件虚拟化".into());
    }
    let manifest_raw = fs::read_to_string(runtime.join("runtime-manifest.json"))
        .map_err(|e| format!("read runtime-manifest.json: {e}"))?;
    let manifest: RuntimeManifest =
        serde_json::from_str(&manifest_raw).map_err(|e| format!("parse runtime-manifest: {e}"))?;
    let golden = runtime.join(&manifest.golden_filename);
    let bases = state.join("bases");
    fs::create_dir_all(&bases).map_err(|e| format!("mkdir bases: {e}"))?;
    let _ = fs::set_permissions(&bases, fs::Permissions::from_mode(0o700));
    let pinned = bases.join(format!("{}.qcow2", manifest.golden_sha256));
    let overlay = state.join("machine.qcow2");
    let qemu_bin = runtime.join("qemu/usr/bin");
    let qemu_lib = runtime.join("qemu/usr/lib");

    if !overlay.exists() {
        if !pinned.exists() {
            let actual = sha256_file(&golden)?;
            if !actual.eq_ignore_ascii_case(&manifest.golden_sha256) {
                return Err("本地认证运行镜像校验失败".into());
            }
            fs::hard_link(&golden, &pinned)
                .or_else(|_| fs::copy(&golden, &pinned).map(|_| ()))
                .map_err(|e| format!("pin golden qcow2: {e}"))?;
        }
        let tmp_overlay = state.join("machine.new.qcow2");
        let status = Command::new(qemu_bin.join("qemu-img"))
            .env("LD_LIBRARY_PATH", &qemu_lib)
            .args([
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                &pinned.to_string_lossy(),
                &tmp_overlay.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("run qemu-img: {e}"))?;
        if !status.success() {
            return Err("创建本地认证镜像失败".into());
        }
        let _ = fs::set_permissions(&tmp_overlay, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp_overlay, &overlay).map_err(|e| format!("install machine.qcow2: {e}"))?;
    }

    let log_file = state.join("boot.log");
    let mut cmd = Command::new(qemu_bin.join("qemu-system-x86_64"));
    cmd.env("LD_LIBRARY_PATH", &qemu_lib)
        .args([
            "-L",
            &runtime.join("qemu/usr/share/qemu").to_string_lossy(),
            "-accel",
            "kvm",
            "-cpu",
            "host,hypervisor=off",
            "-m",
            "256M",
            "-smp",
            "1",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-no-reboot",
            "-uuid",
            device_uuid,
            "-kernel",
            &runtime.join("vmlinuz").to_string_lossy(),
            "-initrd",
            &runtime.join("initramfs").to_string_lossy(),
            "-append",
            "console=ttyS0,115200 quiet panic=-1",
            "-drive",
            &format!("file={},if=virtio,format=qcow2", overlay.to_string_lossy()),
            "-serial",
            &format!("file:{}", log_file.to_string_lossy()),
            "-chardev",
            "stdio,id=adi,signal=off",
            "-device",
            "virtio-serial-pci,id=virtio-serial0",
            "-device",
            &format!("virtserialport,bus=virtio-serial0.0,chardev=adi,name={VIRTIO_PORT_NAME},nr=1"),
            "-object",
            "rng-random,id=rng0,filename=/dev/urandom",
            "-device",
            "virtio-rng-pci,rng=rng0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().map_err(|e| format!("spawn qemu: {e}"))?;
    let stdin = child.stdin.take().ok_or("missing qemu stdin")?;
    let stdout = child.stdout.take().ok_or("missing qemu stdout")?;
    Ok(RunningVm {
        child,
        stdin,
        stdout: BufReader::new(stdout),
    })
}

fn read_vm_line(vm: &mut RunningVm, timeout: Duration) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let fd = vm.stdout.get_ref().as_raw_fd();
    let mut line = String::new();
    loop {
        if !vm.stdout.buffer().is_empty() {
            line.clear();
            let n = vm
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("read ADI stdout: {e}"))?;
            if n == 0 {
                return Err("本地认证组件异常退出".into());
            }
            let cleaned = line.trim_end_matches(&['\r', '\n'][..]);
            if is_protocol_line(cleaned) {
                return Ok(cleaned.to_string());
            }
            continue;
        }
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return Err("本地认证组件响应超时".into());
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = left.as_millis().min(1000) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, ms.max(10)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll ADI stdout: {err}"));
        }
        if rc == 0 {
            continue;
        }
        line.clear();
        let n = vm
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("read ADI stdout: {e}"))?;
        if n == 0 {
            return Err("本地认证组件异常退出".into());
        }
        let cleaned = line.trim_end_matches(&['\r', '\n'][..]);
        if is_protocol_line(cleaned) {
            return Ok(cleaned.to_string());
        }
    }
}

fn is_protocol_line(value: &str) -> bool {
    value == "READY"
        || value.starts_with("S\t")
        || value.starts_with("E\t")
        || value.starts_with("O\t")
        || value.starts_with("R\t")
        || value.starts_with("ERR\t")
}

fn send_vm_command(
    vm: &mut RunningVm,
    text: &str,
    expected_kind: &str,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    vm.stdin
        .write_all(format!("{text}\n").as_bytes())
        .and_then(|_| vm.stdin.flush())
        .map_err(|e| format!("write ADI command: {e}"))?;
    let reply = read_vm_line(vm, timeout)?;
    let parts: Vec<String> = reply.split('\t').map(String::from).collect();
    if parts.first().map(String::as_str) != Some(expected_kind) {
        return Err("本地认证组件返回异常".into());
    }
    Ok(parts)
}

fn close_vm_locked(g: &mut MachineInner) {
    if let Some(mut vm) = g.vm.take() {
        let _ = vm.stdin.write_all(b"Q\n");
        let _ = vm.stdin.flush();
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if vm.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = vm.child.kill();
        let _ = vm.child.wait();
    }
}

fn validate_b64(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 131_072 {
        return Err("Apple 机器认证数据无效".into());
    }
    B64.decode(value)
        .map_err(|_| "Apple 机器认证数据无效".to_string())?;
    Ok(value.to_string())
}

fn plist_b64_field(resp: &plist::Value, key: &str) -> Result<String, String> {
    let field = resp
        .as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(plist::Value::as_dictionary)
        .and_then(|d| d.get(key))
        .ok_or_else(|| format!("Apple 认证响应缺少字段 {key}"))?;
    match field {
        plist::Value::Data(bytes) => validate_b64(&B64.encode(bytes)),
        plist::Value::String(s) => validate_b64(s),
        _ => Err("Apple 机器认证数据无效".into()),
    }
}

fn read_urandom(buf: &mut [u8]) -> Result<(), String> {
    let mut f = fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(buf).map_err(|e| format!("read /dev/urandom: {e}"))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}

/// 在进程内启动轻量回环 ADI HTTP 服务（默认 `127.0.0.1:8791`）及 30 秒空闲回收任务。
pub async fn spawn_loopback_server(
    machine: Arc<LocalAdiMachine>,
    port: u16,
) -> Result<(), String> {
    let idle_machine = machine.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let m = idle_machine.clone();
            let _ = tokio::task::spawn_blocking(move || m.reap_if_idle()).await;
        }
    });

    let app = Router::new()
        .route("/v3/client_info", get(handle_client_info))
        .route("/health", get(handle_health))
        .route("/v3/get_headers", post(handle_get_headers))
        .with_state(machine);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind local ADI {addr}: {e}"))?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(())
}

async fn handle_client_info() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"client_info": CLIENT_INFO, "user_agent": USER_AGENT})),
    )
}

async fn handle_health() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"provider": "local-windows-adi", "ready": true})),
    )
}

async fn handle_get_headers(
    State(machine): State<Arc<LocalAdiMachine>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if body.is_empty() || body.len() > 262_144 {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"result": "GetHeadersError", "message": "认证请求格式无效"})),
        );
    }
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"result": "GetHeadersError", "message": "认证请求格式无效"})),
            );
        }
    };
    let result = tokio::task::spawn_blocking(move || machine.get_headers(&parsed)).await;
    match result {
        Ok(Ok(payload)) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(payload),
        ),
        Ok(Err(msg)) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"result": "GetHeadersError", "message": msg})),
        ),
        Err(_) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"result": "GetHeadersError", "message": "本地认证服务暂时失败，请重试"})),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_lines_match_contract() {
        assert!(is_protocol_line("READY"));
        assert!(is_protocol_line("O\tabc\tdef"));
        assert!(is_protocol_line("S\t0\tcpim"));
        assert!(is_protocol_line("E\t0"));
        assert!(is_protocol_line("R\t0\tmid\tsrm"));
        assert!(is_protocol_line("ERR\tbad"));
        assert!(!is_protocol_line("[    0.123] Linux kernel boot noise"));
        assert_eq!(VIRTIO_PORT_NAME, "org.altkeeper.adi");
    }
}
