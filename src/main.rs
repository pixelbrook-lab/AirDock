//! AirDock: 面向 OpenWrt / iStoreOS 软路由的轻量 iOS 本地签发、无线自动续签与远程 JIT 管家。
//!
//!   airdock daemon [--bind ip:port] [--data dir] [--adi-runtime dir]
//!   airdock phone [--phone ip:port]                    读取设备上的描述文件
//!   airdock pair-usb [file]                            通过 USB 创建远程配对文件
//!   airdock login <apple-id>                           登录并保存 Apple 账号
//!   airdock apps                                       列出当前团队 App ID 与到期时间
//!   airdock app-id-quota                               使用有效缓存会话读取 Apple 注册余量
//!   airdock renew [--phone ip:port] [--dry-run] [--force] [--min-days N]
//!   airdock profile-remove <uuid> [--phone ip:port]    备份后移除设备上的描述文件
//!   airdock profile-restore <file> [--phone ip:port]   恢复已备份的描述文件
//!   airdock profile-cleanup-restore <dir> [--phone ip:port]
//!   airdock jit-launch <bundle-id> [--phone ip:port] [--ddi-dir dir] [--timeout secs]
//!   airdock ddi-fetch [--ddi-dir dir]
//!   airdock serve [--bind ip:port] [--pin PIN] [--dir dir] [--phone ip:port]
//!   airdock version

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod adi_local;
mod app_groups;
mod apple;
mod auto_jit;
mod backups;
mod config;
mod daemon;
mod device_lock;
mod env;
mod events;
mod inventory;
mod jit;
mod manager;
mod phone;
mod profile;
mod profile_cleanup;
mod queue;
mod registry;
mod renewal;
mod repair;
mod scheduler;
mod web;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use phone::dbg;

const PAIRING_FILE: &str = "rp-pairing.plist";

const USAGE: &str = "usage: airdock <daemon|phone|pair-usb|login|apps|app-id-quota|renew|jit-status|jit-launch|ddi-fetch|\
                     profile-remove|profile-restore|profile-cleanup-restore|serve|version> [options]";

/// `profile-remove` 备份移除前描述文件的目录（兼容原目录名）。
const SAVED_DIR: &str = "profili-salvati";

/// 目标设备 `_remotepairing._tcp` 地址（通常端口 49152）：优先 `--phone`，否则读环境变量。
fn phone_addr(opt: Option<String>) -> Result<Option<SocketAddr>, String> {
    opt.or_else(|| env::var("PHONE"))
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse()
                .map_err(|e| format!("invalid device address: {e}"))
        })
        .transpose()
}

/// 按显式连接参数连接设备（供进程内调度器与 CLI 共用）。
async fn open_phone_with(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<phone::PhoneLink, String> {
    let (found, link) = phone::connect_auto_with(addr, PAIRING_FILE, opts, &mut *say).await?;
    if addr != Some(found) {
        say(&format!("Device found at {found}"));
    }
    Ok(link)
}

/// Si collega al telefono, all'indirizzo indicato o a quello trovato in rete.
async fn open_phone(
    addr: Option<SocketAddr>,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<phone::PhoneLink, String> {
    open_phone_with(addr, &phone::ConnectOptions::from_env(), say).await
}

/// Legge e interpreta tutti i profili presenti sul telefono.
async fn phone_profiles(
    link: &mut phone::PhoneLink,
) -> Result<Vec<profile::PhoneProfile>, String> {
    let raw = link.misagent.copy_all().await.map_err(dbg)?;
    Ok(raw.iter().filter_map(|r| profile::parse(r)).collect())
}

fn profile_line(p: &profile::PhoneProfile) -> String {
    format!(
        "   {}  [{}]  scade {} ({} giorni)",
        p.name,
        p.uuid,
        p.expires_text(),
        p.days_left().map(|d| d.to_string()).unwrap_or("?".into())
    )
}

fn print_profile(p: &profile::PhoneProfile) {
    println!("{}", profile_line(p));
}

async fn cmd_phone(addr: Option<SocketAddr>) -> Result<(), String> {
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    let profiles = phone_profiles(&mut link).await?;
    println!("{} profili installati sul telefono:", profiles.len());
    profiles.iter().for_each(print_profile);
    Ok(())
}

async fn cmd_login(apple_id: Option<String>) -> Result<(), String> {
    let apple_id = apple_id.ok_or("uso: altkeeper login <apple-id>")?;
    let password = rpassword::prompt_password(format!("Password di {apple_id}: "))
        .map_err(dbg)?;
    let password = password.trim().to_string();
    if password.is_empty() {
        return Err("password vuota".into());
    }

    apple::set_interactive(true);
    let mut sess = apple::open_session(Path::new("."), &apple_id, &password).await?;
    let team = apple::pick_team(&mut sess, None, true).await?;
    println!(
        "Accesso riuscito. Team: {} ({})",
        team.name.as_deref().unwrap_or("<senza nome>"),
        team.team_id
    );

    print!(
        "Salvare la password su questo server per i rinnovi automatici (file riservato a root)? [s/N] "
    );
    std::io::Write::flush(&mut std::io::stdout()).ok();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).ok();
    let save = matches!(answer.trim().to_lowercase().as_str(), "s" | "si" | "sì" | "y");

    apple::save_account(
        Path::new("."),
        &apple::Account {
            apple_id,
            password: if save { password } else { String::new() },
            team_id: Some(team.team_id),
        },
    )?;
    println!("Account salvato in account.json (permessi 600).");
    Ok(())
}

async fn cmd_apps() -> Result<(), String> {
    let acc = apple::load_account(Path::new("."))?;
    apple::set_interactive(false);
    let mut sess = apple::open_session(Path::new("."), &acc.apple_id, &acc.password).await?;
    let team = apple::pick_team(&mut sess, acc.team_id.as_deref(), false).await?;
    let ids = apple::app_ids(&mut sess, &team).await?;
    println!("Team {}: {} App ID", team.team_id, ids.len());
    for a in &ids {
        let exp = a
            .expiration_date
            .map(|d| d.to_xml_format())
            .unwrap_or_else(|| "-".into());
        println!("   {}  ({})  scade {}", a.identifier, a.name, exp);
    }
    Ok(())
}

pub async fn cmd_renew(
    addr: Option<SocketAddr>,
    dry_run: bool,
    force: bool,
    min_days: i64,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<(), String> {
    let opts = phone::ConnectOptions::from_env();
    if !dry_run && (0..=30).contains(&min_days) {
        let before = manager::inspect_device_inproc(addr, &opts).await?;
        let apps = before["apps"].as_array().ok_or("no_installed_apps")?;
        let missing = inventory::problems(apps);
        let now = config::now_secs();
        let targets = apps
            .iter()
            .filter(|a| {
                !inventory::blocked(a)
                    && (force
                        || a["expires_at"]
                            .as_u64()
                            .is_some_and(|e| e <= now + min_days as u64 * 86400))
            })
            .filter_map(|a| a["bundle"].as_str().map(String::from))
            .collect::<std::collections::HashSet<_>>();
        if !targets.is_empty() {
            let mut pinned = opts.clone();
            pinned.expected_udid = before["device"]["udid"].as_str().map(String::from);
            let checked = manager::renew_device_inproc(addr, &pinned, Some(&targets), say).await?;
            if checked["verified"] != true {
                return Err("renewal_partial_missing_profiles".into());
            }
        } else if missing > 0 {
            return Err("renewal_partial_missing_profiles".into());
        } else {
            say("Nothing to renew: skipping Apple sign-in.");
        }
        return Ok(());
    }
    cmd_renew_with(addr, &opts, dry_run, force, min_days, None, say).await
}

pub async fn cmd_renew_with(
    addr: Option<SocketAddr>,
    opts: &phone::ConnectOptions,
    dry_run: bool,
    force: bool,
    min_days: i64,
    selected: Option<&std::collections::HashSet<String>>,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<(), String> {
    let acc = apple::load_account(Path::new("."))?;
    let _device_operation = device_lock::acquire()?;
    let team_id = acc.team_id.clone().ok_or("team not saved: sign in again")?;

    say("Connecting to the phone...");
    let (found_addr, mut link) =
        phone::connect_auto_with(addr, PAIRING_FILE, opts, &mut *say).await?;
    let raw_before = link.misagent.copy_all().await.map_err(dbg)?;
    let profiles: Vec<_> = raw_before
        .iter()
        .filter_map(|raw| profile::parse(raw).map(|p| (p, raw.as_slice())))
        .collect();
    let current_bytes = profiles
        .iter()
        .map(|(p, raw)| (p.uuid.as_str(), *raw))
        .collect();
    let installed = phone::installed_bundle_ids(&mut link).await?;
    let expected_udid = link
        .hs
        .properties
        .get("UniqueDeviceID")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let mine: Vec<&profile::PhoneProfile> = profiles
        .iter()
        .map(|(p, _)| p)
        .filter(|p| p.team_id.as_deref() == Some(team_id.as_str()))
        .filter(|p| {
            p.bundle_id.as_deref().is_some_and(|id| {
                inventory::owner(id, installed.iter())
                    .is_some_and(|host| selected.is_none_or(|ids| ids.contains(host)))
            })
        })
        .collect();
    say(&format!(
        "{} profiles on the phone, {} for team {team_id}",
        profiles.len(),
        mine.len()
    ));
    if mine.is_empty() {
        return Ok(());
    }

    // Dopo un rinnovo i profili vecchi restano sul telefono: per ogni bundle vale quello che
    // scade più tardi, e si rinnova una volta sola (altrimenti ogni giro rifarebbe il rinnovo
    // finché il profilo vecchio non scade).
    let latest = profile::latest_by_bundle(mine);
    for p in &latest {
        if let (Some(bundle), Some(days)) = (p.bundle_id.as_deref(), p.days_left()) {
            if !force && days > min_days && !app_groups::is_hamster_member(bundle, &team_id) {
                say(&format!(
                    "   {bundle}: expires in {days} days, no renewal needed"
                ));
            }
        }
    }

    // Si decide cosa rinnovare prima di parlare con Apple: se niente è in scadenza non si
    // accede affatto (meno login, meno rischio che Apple limiti le richieste).
    let batches = renewal::batches(latest, &team_id, force, min_days);
    if batches.is_empty() {
        say("Nothing to renew: skipping Apple sign-in.");
        return Ok(());
    }

    // Apple requests can outlast the device tunnel idle timeout.
    drop(link);
    say("Signing in to Apple...");
    apple::set_interactive(false);
    let mut sess = apple::open_session(Path::new("."), &acc.apple_id, &acc.password).await?;
    let team = apple::pick_team(&mut sess, Some(&team_id), false).await?;
    let ids = apple::app_ids(&mut sess, &team).await?;

    for batch in batches {
        let main_id = batch.main_id;
        let paired = main_id.is_some();
        let due = batch.targets(&team_id, force, min_days, &current_bytes)?;
        let mut replacements = Vec::with_capacity(due.len());
        for p in due {
            let bundle = p.bundle_id.as_deref().ok_or("renewal_bundle_missing")?;
            if dry_run {
                if !ids.iter().any(|a| a.identifier == bundle) {
                    say(&format!(
                        "   {bundle}: App ID missing on Apple, WOULD REGISTER (dry run)"
                    ));
                } else {
                    let days = p.days_left().unwrap_or(-1);
                    say(&format!(
                        "   {bundle}: expires in {days} days, WOULD RENEW (dry run)"
                    ));
                }
                continue;
            }
            let bytes = prepare_renewal(&mut sess, &team, &ids, p, paired, say).await?;
            if !paired {
                say("      reconnecting to the phone for installation...");
                let mut link = open_phone_with(Some(found_addr), opts, &mut *say).await?;
                link.misagent.install(bytes.clone()).await.map_err(dbg)?;
                say("      installed on the phone");
            }
            replacements.push(bytes);
        }
        if dry_run || replacements.is_empty() {
            continue;
        }
        let mut link = open_phone_with(Some(found_addr), opts, &mut *say).await?;
        if let Some(main_id) = main_id {
            // A failed download or authorization check above leaves both old
            // profiles intact. Verify the physical device before the first write.
            let actual = link
                .hs
                .properties
                .get("UniqueDeviceID")
                .and_then(|v| v.as_string());
            if expected_udid.is_empty() || actual != Some(expected_udid.as_str()) {
                return Err("renewal_device_mismatch".into());
            }
            profile_cleanup::plan(&raw_before, &replacements, &team_id, &installed)?;
            for bytes in &replacements {
                link.misagent.install(bytes.clone()).await.map_err(dbg)?;
                say("      installed on the phone");
            }
            let actual = link.misagent.copy_all().await.map_err(dbg)?;
            renewal::verify_installed_pair(main_id, &team_id, &actual, &replacements)?;
        }
        say("Final check on the phone:");
        profile_cleanup::cleanup(
            &mut link,
            &raw_before,
            &replacements,
            &team_id,
            &installed,
            &expected_udid,
            Path::new("profile-backups"),
            say,
        )
        .await
        .map_err(|e| {
            if e == "profile_cleanup_restore_required" || e == "profile_cleanup_failed_restored" {
                e
            } else {
                say(&format!("Profile cleanup skipped: {e}"));
                "profile_cleanup_precheck_failed".into()
            }
        })?;
        let after = phone_profiles(&mut link).await?;
        for p in after
            .iter()
            .filter(|p| p.team_id.as_deref() == Some(team_id.as_str()))
        {
            say(&profile_line(p));
        }
    }
    Ok(())
}

async fn prepare_renewal(
    session: &mut isideload::dev::developer_session::DeveloperSession,
    team: &isideload::dev::teams::DeveloperTeam,
    ids: &[isideload::dev::app_ids::AppId],
    installed: &profile::PhoneProfile,
    paired: bool,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<Vec<u8>, String> {
    let bundle = installed
        .bundle_id
        .as_deref()
        .ok_or("renewal_bundle_missing")?;
    let existing = ids.iter().find(|a| a.identifier == bundle);
    let mut app = match existing {
        Some(app) => app.clone(),
        None => {
            say(&format!(
                "   {bundle}: App ID missing on Apple, registering the existing identifier..."
            ));
            let app = apple::register_renewal_app_id(session, team, bundle).await?;
            if app.identifier != bundle {
                return Err("renewal_app_id_mismatch".into());
            }
            app
        }
    };
    if installed.increased_memory_limit && existing.is_none() {
        say(&format!(
            "   {bundle}: restoring INCREASED_MEMORY_LIMIT capability..."
        ));
        if let Err(e) = apple::enable_increased_memory_limit(session, team, &app).await {
            say(&format!(
                "      warning: failed to restore INCREASED_MEMORY_LIMIT: {e}"
            ));
        }
    }
    let days = installed.days_left().unwrap_or(-1);
    say(&format!(
        "   {bundle}: expires in {days} days, downloading a new profile..."
    ));
    let mut new = if paired {
        app_groups::member_profile(session, team, &mut app).await?
    } else {
        apple::download_profile(session, team, &app).await?
    };
    let mut bytes: Vec<u8> = new.encoded_profile.into();
    if installed.increased_memory_limit
        && existing.is_some()
        && profile::parse(&bytes).is_some_and(|p| !p.increased_memory_limit)
    {
        say(&format!(
            "   {bundle}: enabling INCREASED_MEMORY_LIMIT on App ID and redownloading profile..."
        ));
        if apple::enable_increased_memory_limit(session, team, &app)
            .await
            .is_ok()
        {
            new = apple::download_profile(session, team, &app).await?;
            bytes = new.encoded_profile.into();
        }
    }
    let parsed = profile::parse(&bytes).ok_or("renewal_profile_invalid")?;
    if parsed.team_id.as_deref() != Some(&team.team_id)
        || parsed.bundle_id.as_deref() != Some(bundle)
        || parsed
            .expires
            .is_none_or(|t| std::time::SystemTime::from(t) <= std::time::SystemTime::now())
    {
        return Err("renewal_profile_identity_or_expiry".into());
    }
    if installed.increased_memory_limit && !parsed.increased_memory_limit {
        return Err("increased_memory_limit_missing".into());
    }
    if paired {
        app_groups::validate_profile(&bytes, bundle, &team.team_id)?;
        let expiry = profile::parse(&bytes)
            .and_then(|p| p.expires)
            .map(std::time::SystemTime::from);
        let previous = installed.expires.map(std::time::SystemTime::from);
        if previous.is_some() && !expiry.zip(previous).is_some_and(|(new, old)| new > old) {
            return Err("hamster_renewal_expiry_not_extended".into());
        }
    }
    say(&format!(
        "      nuovo profilo valido fino al {}",
        new.date_expire.to_xml_format()
    ));
    Ok(bytes)
}

/// Toglie dal telefono il profilo con questo UUID, dopo averne salvato e riletto una copia in
/// `profili-salvati/` (si rimette con `profile-restore`). Serve a capire se iOS accetta i
/// profili nuovi per un'app installata con quello originale.
async fn cmd_profile_remove(addr: Option<SocketAddr>, uuid: Option<String>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let uuid = uuid.ok_or("uso: altkeeper profile-remove <uuid>")?;
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    let raw = link.misagent.copy_all().await.map_err(dbg)?;
    let (found, parsed) = raw
        .iter()
        .find_map(|r| {
            profile::parse(r)
                .filter(|p| p.uuid.eq_ignore_ascii_case(&uuid))
                .map(|p| (r, p))
        })
        .ok_or("profilo non trovato sul telefono")?;

    std::fs::create_dir_all(SAVED_DIR).map_err(dbg)?;
    std::fs::set_permissions(SAVED_DIR, std::fs::Permissions::from_mode(0o700)).map_err(dbg)?;
    let path = format!("{SAVED_DIR}/{}.mobileprovision", parsed.uuid);
    std::fs::write(&path, found).map_err(dbg)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(dbg)?;
    if std::fs::read(&path).map_err(dbg)? != *found {
        return Err(format!("la copia in {path} non coincide: non tolgo niente"));
    }
    println!("Copia salvata in {path}");

    link.misagent.remove(&parsed.uuid).await.map_err(dbg)?;
    println!("Tolto dal telefono: {}  [{}]", parsed.name, parsed.uuid);
    Ok(())
}

/// Rimette sul telefono un profilo salvato da `profile-remove`.
async fn cmd_profile_restore(addr: Option<SocketAddr>, file: Option<String>) -> Result<(), String> {
    let file = file.ok_or("uso: altkeeper profile-restore <file>")?;
    let bytes = std::fs::read(&file).map_err(dbg)?;
    let parsed = profile::parse(&bytes).ok_or("il file non è un profilo valido")?;
    let mut link = open_phone(addr, &mut |s| println!("{s}")).await?;
    link.misagent.install(bytes).await.map_err(dbg)?;
    println!("Rimesso sul telefono: {}  [{}]", parsed.name, parsed.uuid);
    Ok(())
}

fn main() -> Result<(), String> {
    // 显式指定 2 MiB 工作线程栈，避免 musl 默认 128 KiB 线程栈在深层异步状态机下溢出。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(2 * 1024 * 1024)
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<(), String> {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    isideload::init().map_err(dbg)?;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Err(USAGE.into());
    }
    let cmd = args.remove(0);
    let flag = |name: &str| args.iter().any(|a| a == name);
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };

    match cmd.as_str() {
        "daemon" => {
            let bind_ov = opt("--bind")
                .map(|s| s.parse::<SocketAddr>().map_err(|e| format!("invalid --bind: {e}")))
                .transpose()?;
            let data_ov = opt("--data").map(PathBuf::from);
            let runtime_ov = opt("--adi-runtime").map(PathBuf::from);
            let cfg = config::load_daemon_config(bind_ov, data_ov, runtime_ov)?;
            daemon::run(cfg).await
        }
        "jit-status" => {
            // Read-only diagnostics: explicit device, existing developer services only.
            let id=args.first().ok_or("jit-status <bundle> --phone <address>")?;
            jit::validate_bundle_id(id)?;
            let addr=phone_addr(opt("--phone"))?.ok_or("missing device address")?;
            let opts=phone::ConnectOptions::from_env();
            let udid=opts.expected_udid.as_deref().ok_or("AIRDOCK_EXPECTED_UDID is required")?;
            let team=apple::read_account(Path::new(".")).and_then(|a|a.team_id).ok_or("missing team")?;
            let db=inventory::Inventory::read(Path::new("."))?;
            let record=db.find(udid,&team,id).ok_or("unmanaged application")?;
            let _guard=device_lock::acquire()?;
            tokio::time::timeout(std::time::Duration::from_secs(18),async{
                let mut session=jit::ExistingSession::connect(vec![(addr,opts)],None).await?;
                session.check_application(record).await?;
                let pid=session.running_pid(id).await?;
                println!("{}",serde_json::json!({"eligible":true,"running":pid.is_some(),"activated":false}));
                Ok::<(),String>(())
            }).await.map_err(|_|"probe timeout")?
        }
        "inspect-device" => manager::report_result(manager::inspect_device(phone_addr(opt("--phone"))?).await),
        "renew-device" => manager::report_result(manager::renew_device(phone_addr(opt("--phone"))?).await),
        "probe-device" => manager::report_result(manager::probe_device(phone_addr(opt("--phone"))?.ok_or("missing device address")?).await),
        "device-info" => manager::report_result(manager::device_info(phone_addr(opt("--phone"))?).await),
        "install-bundle" => manager::report_result(manager::install_bundle(
            phone_addr(opt("--phone"))?, args.first().cloned().ok_or("missing bundle path")?
        ).await),
        "verify-app" => manager::report_result(manager::verify(
            phone_addr(opt("--phone"))?, args.first().cloned().ok_or("missing bundle identifier")?
        ).await),
        "version" | "--version" | "-V" => {
            println!("airdock {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "phone" => cmd_phone(phone_addr(opt("--phone"))?).await,
        "pair-usb" => {
            let out = args.first().cloned().unwrap_or_else(|| PAIRING_FILE.into());
            phone::pair_usb(&out).await?;
            println!("pairing remoto creato e salvato in {out}");
            Ok(())
        }
        "login" => cmd_login(args.first().cloned()).await,
        "apps" => cmd_apps().await,
        "app-id-quota" => {
            let available = apple::cached_app_id_quota(Path::new(".")).await?;
            println!("availableQuantity={available}");
            Ok(())
        }
        "renew" => {
            let min_days = opt("--min-days")
                .map(|v| v.parse::<i64>().map_err(|e| format!("--min-days non valido: {e}")))
                .transpose()?
                .unwrap_or(3);
            cmd_renew(
                phone_addr(opt("--phone"))?,
                flag("--dry-run"),
                flag("--force"),
                min_days,
                &mut |s| println!("{s}"),
            )
            .await
        }
        "serve" => {
            let bind: SocketAddr = opt("--bind")
                .unwrap_or_else(|| "127.0.0.1:8787".into())
                .parse()
                .map_err(|e| format!("invalid --bind (expected ip:port): {e}"))?;
            // Prefer env var over CLI arg so PIN does not show up in `ps`.
            let pin = opt("--pin")
                .or_else(|| env::var("WEB_PIN"))
                .filter(|p| !p.is_empty());
            if let Some(dir) = opt("--dir") {
                std::env::set_current_dir(&dir).map_err(|e| format!("--dir {dir}: {e}"))?;
            }
            let phone = phone_addr(opt("--phone"))?;
            web::check_options(bind, &pin)?;
            apple::anisette_url(env::var("ANISETTE_URL").as_deref())?;
            web::serve(bind, pin, phone).await
        }
        "profile-remove" => {
            cmd_profile_remove(phone_addr(opt("--phone"))?, args.first().cloned()).await
        }
        "profile-restore" => {
            cmd_profile_restore(phone_addr(opt("--phone"))?, args.first().cloned()).await
        }
        "profile-cleanup-restore" => {
            let _operation=device_lock::acquire()?;
            let batch=args.first().ok_or("missing backup batch directory")?;
            let mut link=open_phone(phone_addr(opt("--phone"))?,&mut |_|{}).await?;
            let count=profile_cleanup::restore_batch(&mut link,Path::new(batch)).await?;
            println!("Restored {count} backed-up profiles; device readback verified.");
            Ok(())
        }
        "jit-launch" => {
            let bundle_id = args
                .first()
                .filter(|s| !s.starts_with("--"))
                .cloned()
                .ok_or("usage: airdock jit-launch <bundle-id> [--phone ip:port] [--ddi-dir dir] [--timeout secs]")?;
            let ddi_dir = opt("--ddi-dir")
                .map(PathBuf::from)
                .or_else(|| env::var("DDI_DIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("ddi"));
            let timeout_secs = opt("--timeout")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30);
            let req = jit::JitLaunchRequest {
                bundle_id,
                phone_override: phone_addr(opt("--phone"))?,
                ddi_dir,
                disable_memory_limit: !flag("--no-disable-mem"),
                timeout_secs,
                kill_existing: !flag("--no-kill"),
            };
            let res = jit::launch_and_enable_jit(req, Vec::new()).await?;
            println!("{}", serde_json::to_string_pretty(&res).map_err(dbg)?);
            Ok(())
        }
        "ddi-fetch" => {
            let ddi_dir = opt("--ddi-dir")
                .map(PathBuf::from)
                .or_else(|| env::var("DDI_DIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("ddi"));
            let res = jit::fetch_cryptex_ddi(&ddi_dir).await?;
            println!("{}", serde_json::to_string_pretty(&res).map_err(dbg)?);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
