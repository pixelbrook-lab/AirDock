//! Direct installation for the native UI. Never revoke certificates implicitly.
use std::{net::SocketAddr, path::Path};
use idevice::{RsdService, installation_proxy::InstallationProxyClient};
use isideload::{
    dev::devices::DevicesApi,
    sideload::{application::Application, builder::MaxCertsBehavior, cert_identity::CertificateIdentity, sign},
    util::fs_storage::FsStorage,
};
use apple_codesign::{UnifiedSigner, SettingsScope};
use serde_json::{json, Value};
use crate::{app_groups, apple, phone, PAIRING_FILE};

fn event(v: Value) {
    use std::io::Write;
    println!("{}", v);
    let _ = std::io::stdout().flush();
}

fn renewal_progress_event(line: &str) -> Value {
    json!({"event":"renewal_progress","line":line.chars().take(2000).collect::<String>()})
}
pub fn report_result(result: Result<(),String>) -> Result<(),String> {
    if let Err(ref error)=result {
        let codes=["device_connection_failed","account_verification_needed", "device_registration_failed",
            "certificate_unavailable_no_revocation","invalid_bundle","app_id_registration_failed",
            "app_id_quota_exceeded","app_id_unavailable","app_id_invalid","app_id_name_invalid",
            "profile_download_failed","code_signing_failed","device_installation_failed","installed_app_not_found",
            "app_group_configuration_invalid","app_group_authorization_failed","app_group_profile_mismatch","app_group_signature_mismatch",
            "profile_cleanup_precheck_failed","profile_cleanup_failed_restored","profile_cleanup_restore_required"];
        let code=if codes.contains(&error.as_str()) {error.as_str()} else {"operation_failed"};
        event(json!({"event":"error","code":code,"apple_code":apple::failure_code(error)}));
    }
    result
}
fn scoped_bundle_id(id: &str, team: &str) -> String {
    let suffix=format!(".{team}");
    if id.ends_with(&suffix) {id.to_string()} else {format!("{id}{suffix}")}
}
fn app_id_error_code(code: Option<i64>, quota: bool) -> &'static str {
    match code {
        Some(9120) => "app_id_quota_exceeded",
        Some(9401) => "app_id_unavailable",
        Some(9412) => "app_id_invalid",
        Some(35) => "app_id_name_invalid",
        _ if quota => "app_id_quota_exceeded",
        _ => "app_id_registration_failed",
    }
}
fn private_registration_error(text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    use std::io::Write;
    if let Ok(mut f)=std::fs::OpenOptions::new().write(true).create(true).truncate(true)
        .mode(0o600).open("app-id-registration-error.private.log") {
        let _=f.write_all(text.as_bytes());
    }
}
fn prop(link: &phone::PhoneLink, key: &str) -> String {
    link.hs.properties.get(key).and_then(|v| v.as_string()).unwrap_or("").to_string()
}
fn registration_name(name: &str, model: &str) -> String {
    [name,model,"iOS Device"].into_iter().find(|s| !s.trim().is_empty()).unwrap().trim().to_string()
}
async fn link_with(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
) -> Result<phone::PhoneLink, String> {
    let (_, l) = phone::connect_auto_with(addr, PAIRING_FILE, opts, |_: &str| {})
        .await
        .map_err(|_| "device_connection_failed".to_string())?;
    Ok(l)
}

fn device_json(l: &phone::PhoneLink, address: Option<SocketAddr>) -> Value {
    let mut name = prop(l, "DeviceName");
    if name.is_empty() {
        name = prop(l, "ProductType");
    }
    let mut os = prop(l, "ProductVersion");
    if os.is_empty() {
        os = prop(l, "OSVersion");
    }
    json!({
        "event": "device",
        "name": name,
        "udid": prop(l, "UniqueDeviceID"),
        "os": os,
        "model": prop(l, "ProductType"),
        "address": address.map(|a| a.to_string()),
    })
}

pub async fn probe_device_inproc(
    addr: SocketAddr,
    opts: &phone::ConnectOptions,
) -> Result<Value, String> {
    let _operation = crate::device_lock::acquire()?;
    let l = phone::connect_with(addr, PAIRING_FILE, opts)
        .await
        .map_err(|_| "device_connection_failed".to_string())?;
    Ok(device_json(&l, Some(addr)))
}

pub async fn device_info_inproc(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
) -> Result<Value, String> {
    let (actual, l) = phone::connect_auto_with(addr, PAIRING_FILE, opts, |_: &str| {})
        .await
        .map_err(|_| "device_connection_failed".to_string())?;
    Ok(device_json(&l, Some(actual)))
}

pub async fn verify_inproc(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    id: &str,
) -> Result<Option<Value>, String> {
    let mut l = link_with(addr, opts).await?;
    app_info(&mut l, id).await
}

pub async fn probe_device(addr: SocketAddr) -> Result<(), String> {
    event(probe_device_inproc(addr, &phone::ConnectOptions::from_env()).await?);
    Ok(())
}

pub async fn device_info(addr: Option<SocketAddr>) -> Result<(), String> {
    event(device_info_inproc(addr, &phone::ConnectOptions::from_env()).await?);
    Ok(())
}

async fn app_info(l: &mut phone::PhoneLink, id: &str) -> Result<Option<Value>,String> {
    let mut p = InstallationProxyClient::connect_rsd(&mut l.adapter,&mut l.hs).await.map_err(phone::dbg)?;
    let options: plist::Value = plist::from_bytes(
        br#"<?xml version="1.0"?><plist version="1.0"><dict><key>ApplicationType</key><string>User</string><key>ReturnAttributes</key><array><string>CFBundleIdentifier</string><string>CFBundleShortVersionString</string><string>CFBundleVersion</string><string>CFBundleDisplayName</string></array></dict></plist>"#
    ).map_err(phone::dbg)?;
    for item in p.browse(Some(options)).await.map_err(phone::dbg)? {
        if let Some(d) = item.as_dictionary() {
            if d.get("CFBundleIdentifier").and_then(|v|v.as_string()) == Some(id) {
                return Ok(Some(json!({
                    "bundle_id":id,
                    "version":d.get("CFBundleShortVersionString").and_then(|v|v.as_string()).unwrap_or(""),
                    "build":d.get("CFBundleVersion").and_then(|v|v.as_string()).unwrap_or("")
                })));
            }
        }
    }
    Ok(None)
}

pub async fn verify(addr: Option<SocketAddr>, id: String) -> Result<(), String> {
    let app = verify_inproc(addr, &phone::ConnectOptions::from_env(), &id).await?;
    event(json!({"event": "verification", "app": app}));
    Ok(())
}
const INCREASED_MEMORY_ENTITLEMENT: &str = "com.apple.developer.kernel.increased-memory-limit";

fn plist_has_increased_memory(val: &plist::Value) -> bool {
    val.as_dictionary()
        .and_then(|d| d.get(INCREASED_MEMORY_ENTITLEMENT))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false)
}

fn profile_has_increased_memory_limit(data: &[u8]) -> bool {
    let Some(start) = data.windows(6).position(|w| w == b"<plist") else {
        return false;
    };
    let Some(end) = data.windows(8).rposition(|w| w == b"</plist>").map(|p| p + 8) else {
        return false;
    };
    if start >= end {
        return false;
    }
    let Ok(v) = plist::Value::from_reader_xml(&data[start..end]) else {
        return false;
    };
    v.as_dictionary()
        .and_then(|d| d.get("Entitlements"))
        .is_some_and(plist_has_increased_memory)
}

/// 流式扫描 Mach-O `LC_CODE_SIGNATURE` 中的嵌入 XML Entitlements（零大文件读入内存）。
pub(crate) fn macho_has_entitlements(
    path: &Path,
    all_arm64: bool,
    matches: impl Fn(u32, &plist::Value) -> bool,
) -> bool {
    use std::io::Read;
    const CPU_ARM64: u32 = 0x0100_000c;
    let Ok(mut file) = std::fs::File::open(path) else { return false };
    let Ok(metadata) = file.metadata() else { return false };
    let size = metadata.len();
    let mut header = [0u8; 8];
    if file.read_exact(&mut header).is_err() { return false; }
    let magic = u32::from_be_bytes(header[..4].try_into().unwrap());
    if !matches!(magic, 0xcafe_babe | 0xcafe_babf | 0xbeba_feca | 0xbfba_feca) {
        return slice_has_entitlements(&mut file, 0, size, None, &matches);
    }
    let wide = matches!(magic, 0xcafe_babf | 0xbfba_feca);
    let swapped = matches!(magic, 0xbeba_feca | 0xbfba_feca);
    let word = |bytes: &[u8]| {
        let bytes = bytes.try_into().unwrap();
        if swapped { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
    };
    let dword = |bytes: &[u8]| {
        let bytes = bytes.try_into().unwrap();
        if swapped { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) }
    };
    let count = word(&header[4..]) as usize;
    if count == 0 || count > 32 { return false; }
    let stride = if wide { 32 } else { 20 };
    let mut table = vec![0u8; stride * count];
    if file.read_exact(&mut table).is_err() { return false; }
    let mut slices = Vec::with_capacity(count);
    for arch in table.chunks_exact(stride) {
        let cpu = word(&arch[..4]);
        let (offset, len) = if wide {
            (dword(&arch[8..16]), dword(&arch[16..24]))
        } else {
            (u64::from(word(&arch[8..12])), u64::from(word(&arch[12..16])))
        };
        if offset < (8 + table.len()) as u64 || len < 32 ||
            offset.checked_add(len).is_none_or(|end| end > size) {
            return false;
        }
        slices.push((cpu, offset, len));
    }
    let mut arm64 = slices.iter().copied().filter(|(cpu, _, _)| *cpu == CPU_ARM64);
    if all_arm64 {
        let mut selected = arm64.peekable();
        return selected.peek().is_some() && selected.all(|(cpu, offset, len)|
            slice_has_entitlements(&mut file, offset, len, Some(cpu), &matches));
    }
    // Keep the existing large-app capability probe's preferred architecture.
    let (cpu, offset, len) = arm64.next().unwrap_or(slices[0]);
    slice_has_entitlements(&mut file, offset, len, Some(cpu), &matches)
}

fn slice_has_entitlements(
    f: &mut std::fs::File,
    slice_off: u64,
    slice_size: u64,
    expected_cpu: Option<u32>,
    matches: &impl Fn(u32, &plist::Value) -> bool,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut head = [0u8; 32];
    if f.seek(SeekFrom::Start(slice_off)).is_err() || f.read_exact(&mut head).is_err() ||
        head[0..4] != [0xcf, 0xfa, 0xed, 0xfe] { return false; }
    let cpu = u32::from_le_bytes(head[4..8].try_into().unwrap());
    if expected_cpu.is_some_and(|expected| expected != cpu) { return false; }
    let ncmds = u32::from_le_bytes(head[16..20].try_into().unwrap());
    let sizeofcmds = u32::from_le_bytes(head[20..24].try_into().unwrap()) as usize;
    if ncmds > 4096 || sizeofcmds > 4 * 1024 * 1024 || 32 + sizeofcmds as u64 > slice_size {
        return false;
    }
    let mut cmds = vec![0u8; sizeofcmds];
    if f.read_exact(&mut cmds).is_err() {
        return false;
    }
    let mut sig_range = None;
    let mut off = 0usize;
    for _ in 0..ncmds {
        if off + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(cmds[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off + cmdsize > cmds.len() {
            break;
        }
        if cmd == 0x1d && cmdsize >= 16 {
            let dataoff = u32::from_le_bytes(cmds[off + 8..off + 12].try_into().unwrap()) as u64;
            let len = u64::from(u32::from_le_bytes(cmds[off + 12..off + 16].try_into().unwrap()));
            if len < 12 || dataoff + len > slice_size { return false; }
            sig_range = Some((slice_off + dataoff, len));
            break;
        }
        off += cmdsize;
    }
    let Some((sb_base, sig_size)) = sig_range else {
        return false;
    };
    let mut sb_hdr = [0u8; 12];
    if f.seek(SeekFrom::Start(sb_base)).is_err() || f.read_exact(&mut sb_hdr).is_err() {
        return false;
    }
    let sb_magic = u32::from_be_bytes(sb_hdr[0..4].try_into().unwrap());
    let sb_count = u32::from_be_bytes(sb_hdr[8..12].try_into().unwrap()) as usize;
    let sb_len = u64::from(u32::from_be_bytes(sb_hdr[4..8].try_into().unwrap()));
    if sb_magic != 0xfade_0cc0 || sb_count == 0 || sb_count > 128 ||
        sb_len > sig_size || 12 + 8 * sb_count as u64 > sb_len {
        return false;
    }
    let mut idx_buf = vec![0u8; sb_count * 8];
    if f.read_exact(&mut idx_buf).is_err() {
        return false;
    }
    for i in 0..sb_count {
        if u32::from_be_bytes(idx_buf[i * 8..i * 8 + 4].try_into().unwrap()) != 5 {
            continue;
        }
        let blob_off = u32::from_be_bytes(idx_buf[i * 8 + 4..i * 8 + 8].try_into().unwrap()) as u64;
        if blob_off + 8 > sb_len { return false; }
        let mut sub_hdr = [0u8; 8];
        if f.seek(SeekFrom::Start(sb_base.saturating_add(blob_off))).is_err()
            || f.read_exact(&mut sub_hdr).is_err()
        {
            continue;
        }
        let sub_magic = u32::from_be_bytes(sub_hdr[0..4].try_into().unwrap());
        let sub_len = u32::from_be_bytes(sub_hdr[4..8].try_into().unwrap()) as usize;
        if sub_magic == 0xfade_7171 && sub_len > 8 && sub_len <= 1024 * 1024 && blob_off + sub_len as u64 <= sb_len {
            let mut xml = vec![0u8; sub_len - 8];
            if f.read_exact(&mut xml).is_ok() {
                if let Ok(v) = plist::Value::from_reader_xml(xml.as_slice()) {
                    if matches(cpu, &v) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// 检测 `.app` / `.appex` 是否声明 `com.apple.developer.kernel.increased-memory-limit`。
pub fn bundle_needs_increased_memory_limit(bundle_dir: &Path) -> bool {
    if !bundle_dir.is_dir() {
        return false;
    }
    // 1. 主可执行文件内嵌 Mach-O 代码签名 Entitlements
    if let Ok(info_bytes) = std::fs::read(bundle_dir.join("Info.plist")) {
        if let Ok(info) = plist::from_bytes::<plist::Value>(&info_bytes) {
            if let Some(exec) = info
                .as_dictionary()
                .and_then(|d| d.get("CFBundleExecutable"))
                .and_then(plist::Value::as_string)
                .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\'))
            {
                if macho_has_entitlements(&bundle_dir.join(exec), false, |_, value| plist_has_increased_memory(value)) {
                    return true;
                }
            }
        }
    }
    // 2. 包内原有 embedded.mobileprovision
    if let Ok(raw) = std::fs::read(bundle_dir.join("embedded.mobileprovision")) {
        if profile_has_increased_memory_limit(&raw) {
            return true;
        }
    }
    // 3. 包根目录附带的 *.entitlements plist
    if let Ok(entries) = std::fs::read_dir(bundle_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("entitlements") {
                if let Ok(raw) = std::fs::read(&p) {
                    if let Ok(v) = plist::from_bytes::<plist::Value>(&raw) {
                        if plist_has_increased_memory(&v) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn profile_entitlements(data: &[u8]) -> Result<String,String> {
    let v=app_groups::profile_plist(data)?;
    let e=v.as_dictionary().and_then(|d|d.get("Entitlements")).ok_or("missing entitlements")?;
    let mut out=Vec::new(); e.to_writer_xml(&mut out).map_err(phone::dbg)?;
    String::from_utf8(out).map_err(phone::dbg)
}
pub async fn install_bundle(addr: Option<SocketAddr>, path: String) -> Result<(), String> {
    let opts = phone::ConnectOptions::from_env();
    let expected_team = crate::env::var("EXPECTED_TEAM");
    let last_pct = std::sync::atomic::AtomicU64::new(u64::MAX);
    let res = install_bundle_inproc(addr, &opts, expected_team.as_deref(), &path, |v| {
        if v.get("event").and_then(Value::as_str) == Some("progress") {
            if let Some(pct) = v.get("percent").and_then(Value::as_u64) {
                if last_pct.swap(pct, std::sync::atomic::Ordering::Relaxed) == pct {
                    return;
                }
            }
        }
        event(v);
    })
    .await?;
    event(res);
    Ok(())
}

/// 进程内线程安全安装（供 AirDock 单二进制队列直调，返回 `{"event":"installed","app":...,"team":...}`）。
pub async fn install_bundle_inproc(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    expected_team: Option<&str>,
    path: &str,
    on_event: impl Fn(Value) + Send + Sync,
) -> Result<Value, String> {
    let _device_operation = crate::device_lock::acquire()?;
    let bundle = Path::new(path).canonicalize().map_err(phone::dbg)?;
    if !bundle.is_dir() {
        return Err("invalid bundle directory".into());
    }
    on_event(json!({"event": "stage", "stage": "connecting"}));
    let mut l = link_with(addr, opts).await?;
    let udid = prop(&l, "UniqueDeviceID");
    if udid.is_empty() {
        return Err("device did not provide its identifier".into());
    }
    if let Some(expected) = opts.expected_udid.as_deref() {
        if expected != udid {
            return Err("device_connection_failed".into());
        }
    }
    let account = apple::load_account(Path::new("."))?;
    let mut session = apple::open_session(Path::new("."), &account.apple_id, &account.password)
        .await
        .map_err(|_| "account_verification_needed".to_string())?;
    let team = apple::pick_team(&mut session, account.team_id.as_deref(), false).await?;
    if let Some(expected) = expected_team {
        if expected != team.team_id {
            return Err("account_verification_needed".into());
        }
    }
    let mut app = Application::new(bundle.clone()).map_err(|_| "invalid_bundle".to_string())?;
    let wants_shared_group = app_groups::prepare_bundle(&mut app.bundle, &team.team_id)?;
    let name = registration_name(&prop(&l, "DeviceName"), &prop(&l, "ProductType"));
    session
        .ensure_device_registered(&team, &name, &udid, None)
        .await
        .map_err(|error| {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open("device-registration-error.private.log")
            {
                let _ = write!(file, "{error:?}");
            }
            "device_registration_failed".to_string()
        })?;
    let devices = session.list_devices(&team, None).await.map_err(phone::dbg)?;
    let matched = devices.iter().find(|d| d.device_number == udid);
    let diag = json!({"device_count": devices.len(), "matched": matched.is_some(), "status": matched.and_then(|d| d.status.clone())});
    let _ = std::fs::write("device-registration.private.json", diag.to_string());
    let storage = Path::new("signing").join(&team.team_id);
    std::fs::create_dir_all(&storage).map_err(phone::dbg)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).map_err(phone::dbg)?;
    let cert = CertificateIdentity::retrieve(
        "iOS Application Manager",
        &account.apple_id,
        &mut session,
        &team,
        &FsStorage::new(storage),
        &MaxCertsBehavior::Error,
    )
    .await
    .map_err(|_| "certificate_unavailable_no_revocation".to_string())?;
    let mut id = app.main_bundle_id().map_err(phone::dbg)?;
    let candidate = scoped_bundle_id(&id, &team.team_id);
    let original_installed = app_info(&mut l, &id).await?.is_some();
    // Use the team-scoped pair from the outset for new Hamster installs, so a
    // collision on the extension cannot strand a third registration.
    let use_candidate = !original_installed && (wants_shared_group || app_info(&mut l, &candidate).await?.is_some());
    if use_candidate {
        app.update_bundle_id(&id, &candidate).map_err(phone::dbg)?;
        id = candidate.clone();
    }
    if wants_shared_group || use_candidate {
        app.bundle.write_info().map_err(phone::dbg)?;
        for extension in app.bundle.app_extensions() {
            extension.write_info().map_err(phone::dbg)?;
        }
    }
    // 大包（如 1–2 GB）在注册 App ID 与就地签名阶段可能耗时数十秒；先释放初始隧道，
    // 签名完成后再建立新鲜隧道并挂载 Heartbeat 保活，避免无线传输中途因老隧道超时断开。
    drop(l);
    on_event(json!({"event": "stage", "stage": "signing", "team": team.team_id, "bundle_id": id}));
    // Preserve bundle identifiers so updates do not silently create another app.
    let mut ids = match app.register_app_ids(&mut session, &team).await {
        Ok(ids) => ids,
        Err(error) => {
            let code = error.iter_reports().find_map(|node| {
                match node.downcast_current_context::<isideload::SideloadError>() {
                    Some(isideload::SideloadError::DeveloperError(code, _)) => Some(*code),
                    _ => None,
                }
            });
            private_registration_error(&format!("{error:?}"));
            if code == Some(9401) && !original_installed && id != candidate {
                app.update_bundle_id(&id, &candidate)
                    .map_err(|_| "invalid_bundle".to_string())?;
                id = candidate;
                app.bundle.write_info().map_err(phone::dbg)?;
                for extension in app.bundle.app_extensions() {
                    extension.write_info().map_err(phone::dbg)?;
                }
                on_event(json!({"event": "stage", "stage": "signing", "bundle_id": id}));
                app.register_app_ids(&mut session, &team)
                    .await
                    .map_err(|error| {
                        let code = error.iter_reports().find_map(|node| {
                            match node.downcast_current_context::<isideload::SideloadError>() {
                                Some(isideload::SideloadError::DeveloperError(code, _)) => Some(*code),
                                _ => None,
                            }
                        });
                        let text = format!("{error:?}");
                        private_registration_error(&text);
                        app_id_error_code(code, text.contains("Not enough available app IDs"))
                            .to_string()
                    })?
            } else {
                return Err(app_id_error_code(
                    code,
                    format!("{error:?}").contains("Not enough available app IDs"),
                )
                .to_string());
            }
        }
    };
    if wants_shared_group {
        let extension_id = app.bundle.app_extensions()[0].bundle_identifier().ok_or("app_group_configuration_invalid")?;
        for member in [id.as_str(), extension_id] {
            if !ids.iter().any(|app_id| app_id.identifier == member) {
                return Err("app_group_configuration_invalid".into());
            }
        }
    }
    let bundles = app.bundle.collect_bundles_sorted();
    for b in &bundles {
        let mut settings = sign::signing_settings(&cert).map_err(phone::dbg)?;
        if let Some(bid) = b.bundle_identifier() {
            if let Some(appid) = ids.iter_mut().find(|a| a.identifier == bid) {
                use isideload::dev::app_ids::AppIdsApi;
                let wants_high_mem = bundle_needs_increased_memory_limit(&b.bundle_dir);
                if wants_high_mem {
                    on_event(json!({
                        "event": "info",
                        "detail": "enabling_increased_memory_limit",
                        "bundle_id": bid
                    }));
                    if let Err(e) = session.add_increased_memory_limit(&team, appid).await {
                        use std::io::Write;
                        use std::os::unix::fs::OpenOptionsExt;
                        if let Ok(mut f) = std::fs::OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .mode(0o600)
                            .open("increased-memory-error.private.log")
                        {
                            let _ = writeln!(f, "{e:?}");
                        }
                    }
                }
                let profile = if wants_shared_group && app_groups::is_hamster_member(bid, &team.team_id) {
                    app_groups::member_profile(&mut session, &team, appid).await?
                } else { session
                    .download_team_provisioning_profile(&team, appid, None)
                    .await
                    .map_err(|e| {
                        let path = Path::new("install-profile-error.private.log");
                        use std::io::Write;
                        use std::os::unix::fs::OpenOptionsExt;
                        if let Ok(mut f) = std::fs::OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(path)
                        {
                            let _ = writeln!(f, "{e:?}");
                        }
                        "profile_download_failed".to_string()
                    })? };
                let profile_bytes: &[u8] = profile.encoded_profile.as_ref();
                if wants_high_mem {
                    on_event(json!({
                        "event": "info",
                        "detail": if profile_has_increased_memory_limit(profile_bytes) {
                            "increased_memory_limit_granted"
                        } else {
                            "increased_memory_limit_missing"
                        },
                        "bundle_id": bid
                    }));
                }
                std::fs::write(b.bundle_dir.join("embedded.mobileprovision"), profile_bytes)
                    .map_err(phone::dbg)?;
                settings
                    .set_entitlements_xml(
                        SettingsScope::Main,
                        if wants_shared_group && app_groups::is_hamster_member(bid, &team.team_id) {
                            app_groups::signing_entitlements(profile_bytes, bid, &team.team_id)?
                        } else {
                            profile_entitlements(profile_bytes)?
                        },
                    )
                    .map_err(phone::dbg)?;
            }
        }
        UnifiedSigner::new(settings)
            .sign_path_in_place(&b.bundle_dir)
            .map_err(|_| "code_signing_failed".to_string())?;
    }
    if wants_shared_group {
        app_groups::verify_signed_bundle(&app.bundle, &team.team_id)?;
        app_groups::verify_signed_bundle(&app.bundle.app_extensions()[0], &team.team_id)?;
    }
    on_event(json!({"event": "stage", "stage": "installing"}));
    let mut l = link_with(addr, opts).await?;
    // 在大包无线推送与安装期间持续维持 HeartbeatClient 心跳，防止设备端休眠断链
    let hb_handle = match idevice::heartbeat::HeartbeatClient::connect_rsd(&mut l.adapter, &mut l.hs).await {
        Ok(mut hb) => Some(tokio::spawn(async move {
            let mut interval = 15u64;
            while let Ok(next_iv) = hb.get_marco(interval.saturating_add(5)).await {
                interval = next_iv.clamp(5, 30);
                if hb.send_polo().await.is_err() {
                    break;
                }
            }
        })),
        Err(e) => {
            tracing::warn!("install heartbeat unavailable: {e:?}");
            None
        }
    };
    struct InstallHeartbeatGuard(Option<tokio::task::JoinHandle<()>>);
    impl Drop for InstallHeartbeatGuard {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                h.abort();
            }
        }
    }
    let _hb_guard = InstallHeartbeatGuard(hb_handle);

    isideload::sideload::install::install_app_rsd(&mut l.adapter, &mut l.hs, &bundle, |pct| {
        on_event(json!({"event": "progress", "percent": pct}));
    })
    .await
    .map_err(|e| {
        tracing::error!("install_app_rsd failed for {id}: {e:?}");
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open("install-device-error.private.log")
        {
            let _ = writeln!(f, "{e:?}");
        }
        "device_installation_failed".to_string()
    })?;
    on_event(json!({"event": "stage", "stage": "verifying"}));
    let installed = app_info(&mut l, &id)
        .await?
        .ok_or("installed_app_not_found")?;
    Ok(json!({"event": "installed", "app": installed, "team": team.team_id}))
}

#[cfg(test)]
mod tests {
    use super::registration_name;
    #[test]
    fn scoped_identifier_is_stable() {
        assert_eq!(super::scoped_bundle_id("app.test", "TEAM"),"app.test.TEAM");
        assert_eq!(super::scoped_bundle_id("app.test.TEAM", "TEAM"),"app.test.TEAM");
    }
    #[test]
    fn registration_errors_are_distinct() {
        use super::app_id_error_code;
        assert_eq!(app_id_error_code(Some(9401),false),"app_id_unavailable");
        assert_eq!(app_id_error_code(Some(9412),false),"app_id_invalid");
        assert_eq!(app_id_error_code(Some(9120),false),"app_id_quota_exceeded");
        assert_eq!(app_id_error_code(None,true),"app_id_quota_exceeded");
        assert_eq!(app_id_error_code(Some(35),false),"app_id_name_invalid");
        assert_eq!(app_id_error_code(None,false),"app_id_registration_failed");
    }
    #[test]
    fn remote_handshake_without_name_uses_model() {
        assert_eq!(registration_name("", "iPad16,2"), "iPad16,2");
        assert_eq!(registration_name(" ", ""), "iOS Device");
        assert_eq!(registration_name("My iPhone", "iPhone17,1"), "My iPhone");
    }
    #[test]
    fn detects_increased_memory_entitlement_from_macho_and_profile() {
        let dir = std::env::temp_dir().join(format!("airdock-imem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Andarium</string>
</dict></plist>"#,
        )
        .unwrap();

        // 构造最小合法 ARM64 Mach-O + LC_CODE_SIGNATURE + SuperBlob + CSMAGIC_EMBEDDED_ENTITLEMENTS
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.developer.kernel.increased-memory-limit</key><true/>
</dict></plist>"#;
        let sub_len = (8 + xml.len()) as u32;
        let sb_len = 12 + 8 + sub_len;
        let dataoff: u32 = 32 + 16; // header(32) + LC_CODE_SIGNATURE(16)
        let mut macho = Vec::new();
        macho.extend_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]); // MH_MAGIC_64
        macho.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        macho.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        macho.extend_from_slice(&16u32.to_le_bytes()); // sizeofcmds = 16
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        // LC_CODE_SIGNATURE
        macho.extend_from_slice(&0x1du32.to_le_bytes());
        macho.extend_from_slice(&16u32.to_le_bytes());
        macho.extend_from_slice(&dataoff.to_le_bytes());
        macho.extend_from_slice(&sb_len.to_le_bytes());
        // SuperBlob (BE)
        macho.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
        macho.extend_from_slice(&sb_len.to_be_bytes());
        macho.extend_from_slice(&1u32.to_be_bytes());
        // Index entry (slot 5 = entitlements, offset 20)
        macho.extend_from_slice(&5u32.to_be_bytes());
        macho.extend_from_slice(&20u32.to_be_bytes());
        // Entitlements blob
        macho.extend_from_slice(&0xfade_7171u32.to_be_bytes());
        macho.extend_from_slice(&sub_len.to_be_bytes());
        macho.extend_from_slice(xml);

        std::fs::write(dir.join("Andarium"), &macho).unwrap();
        assert!(super::bundle_needs_increased_memory_limit(&dir));

        // 换成无大内存权限的普通可执行文件
        std::fs::write(dir.join("Andarium"), &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap();
        assert!(!super::bundle_needs_increased_memory_limit(&dir));

        // 兜底：通过 embedded.mobileprovision 检测
        std::fs::write(
            dir.join("embedded.mobileprovision"),
            br#"CMS<plist version="1.0"><dict><key>Entitlements</key><dict><key>com.apple.developer.kernel.increased-memory-limit</key><true/></dict></dict></plist>"#,
        )
        .unwrap();
        assert!(super::bundle_needs_increased_memory_limit(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}


/// Paired device inspection never contacts Apple or starts anisette.
pub async fn inspect_device_inproc(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
) -> Result<Value, String> {
    let _operation = crate::device_lock::acquire()?;
    let mut l = link_with(addr, opts).await?;
    let account = apple::read_account(Path::new("."));
    let team = account.as_ref().and_then(|a| a.team_id.as_deref());
    let mut profiles = crate::phone_profiles(&mut l).await?;
    let installed = phone::installed_bundle_ids(&mut l).await?;
    crate::profile::retain_installed_main(&mut profiles, &installed);
    let epoch = |d: Option<plist::Date>| {
        d.and_then(|v| {
            std::time::SystemTime::from(v)
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
        })
        .map(|v| v.as_secs())
    };
    let apps: Vec<Value> = crate::profile::latest_by_bundle(
        profiles
            .iter()
            .filter(|p| p.team_id.as_deref() == team && team.is_some()),
    )
    .into_iter()
    .map(|p| {
        json!({
            "bundle": p.bundle_id,
            "label": p.bundle_id.as_deref().unwrap_or("").strip_suffix(&format!(".{}", team.unwrap_or(""))).unwrap_or(p.bundle_id.as_deref().unwrap_or("")),
            "created": epoch(p.created),
            "expires_at": epoch(p.expires),
            "expires": p.expires_text(),
            "days": p.days_left(),
        })
    })
    .collect();
    Ok(json!({
        "event": "inspection",
        "device": {
            "udid": prop(&l, "UniqueDeviceID"),
            "model": prop(&l, "ProductType"),
            "name": prop(&l, "DeviceName"),
            "os": prop(&l, "ProductVersion"),
        },
        "apps": apps,
    }))
}

pub async fn inspect_device(addr: Option<SocketAddr>) -> Result<(), String> {
    event(inspect_device_inproc(addr, &phone::ConnectOptions::from_env()).await?);
    Ok(())
}

pub async fn renew_device_inproc(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    mut on_line: impl FnMut(&str) + Send,
) -> Result<Value, String> {
    let mut lines = Vec::new();
    let mut emit_line = |s: &str| {
        lines.push(s.to_string());
        on_line(s);
    };
    emit_line("Connecting to the phone...");
    let result = renew_device_inner(addr, opts, &mut emit_line).await;
    if let Err(ref error) = result {
        lines.push(format!("Error: {error}"));
        crate::web::append_log(&lines, false);
    }
    result
}

pub async fn renew_device(addr: Option<SocketAddr>) -> Result<(), String> {
    let res = renew_device_inproc(addr, &phone::ConnectOptions::from_env(), |s| {
        event(renewal_progress_event(s));
    })
    .await?;
    event(res);
    Ok(())
}

async fn renew_device_inner(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<Value, String> {
    let before = inspect_device_inproc(addr, opts).await?;
    if before["apps"].as_array().is_none_or(|a| a.is_empty()) {
        return Err("no_installed_apps".into());
    }
    crate::cmd_renew_with(addr, opts, false, true, 3, say).await?;
    say("Final check on the phone:");
    let after = inspect_device_inproc(addr, opts).await?;
    let verified = before["apps"]
        .as_array()
        .unwrap()
        .iter()
        .all(|old| {
            after["apps"].as_array().unwrap().iter().any(|new| {
                old["bundle"] == new["bundle"]
                    && new["expires_at"]
                        .as_u64()
                        .zip(old["expires_at"].as_u64())
                        .is_some_and(|(n, o)| n > o)
            })
        });
    if !verified {
        return Err("renewal_verification_failed".into());
    }
    Ok(json!({"event": "renewal", "verified": true, "apps": after["apps"]}))
}

#[cfg(test)]
mod renewal_progress_tests {
    use super::*;
    #[test]
    fn progress_is_structured_and_preserves_real_stage_text() {
        let value=renewal_progress_event("Connecting to the phone...\n\"quoted\"");
        assert_eq!(value["event"],"renewal_progress");
        let roundtrip:Value=serde_json::from_str(&serde_json::to_string(&value).unwrap()).unwrap();
        assert_eq!(roundtrip["line"],"Connecting to the phone...\n\"quoted\"");
    }
    #[test]
    fn progress_payload_is_bounded_without_splitting_unicode() {
        let value=renewal_progress_event(&"签".repeat(3000));
        assert_eq!(value["line"].as_str().unwrap().chars().count(),2000);
    }
}
