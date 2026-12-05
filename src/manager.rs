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
use crate::{apple, phone, PAIRING_FILE};

fn event(v: Value) {
    use std::io::Write;
    println!("{}", v);
    let _ = std::io::stdout().flush();
}

fn renewal_progress_event(line: &str) -> Value {
    json!({"event":"renewal_progress","line":line.chars().take(2000).collect::<String>()})
}

fn renewal_progress(lines: &mut Vec<String>, line: &str) {
    lines.push(line.to_string());
    event(renewal_progress_event(line));
}
pub fn report_result(result: Result<(),String>) -> Result<(),String> {
    if let Err(ref error)=result {
        let codes=["device_connection_failed","account_verification_needed", "device_registration_failed",
            "certificate_unavailable_no_revocation","invalid_bundle","app_id_registration_failed",
            "app_id_quota_exceeded","app_id_unavailable","app_id_invalid","app_id_name_invalid",
            "profile_download_failed","code_signing_failed","device_installation_failed","installed_app_not_found",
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
async fn link(addr: Option<SocketAddr>) -> Result<phone::PhoneLink,String> {
    let (_, l) = phone::connect_auto(addr, PAIRING_FILE, &mut |_: &str|{}).await.map_err(|_|"device_connection_failed".to_string())?;
    Ok(l)
}
pub async fn probe_device(addr: SocketAddr) -> Result<(),String> {
    let _operation=crate::device_lock::acquire()?;
    let l=phone::connect(addr,PAIRING_FILE).await.map_err(|_|"device_connection_failed".to_string())?;
    emit_device(&l,Some(addr)); Ok(())
}
pub async fn device_info(addr: Option<SocketAddr>) -> Result<(),String> {
    let (actual,l)=phone::connect_auto(addr,PAIRING_FILE,&mut |_: &str|{}).await.map_err(|_|"device_connection_failed".to_string())?;
    emit_device(&l,Some(actual)); Ok(())
}
fn emit_device(l: &phone::PhoneLink, address: Option<SocketAddr>) {
    let mut name=prop(&l,"DeviceName");
    if name.is_empty(){name=prop(&l,"ProductType");}
    let mut os=prop(&l,"ProductVersion");
    if os.is_empty(){os=prop(&l,"OSVersion");}
    event(json!({"event":"device","name":name,"udid":prop(&l,"UniqueDeviceID"),
        "os":os,"model":prop(&l,"ProductType"),"address":address.map(|a|a.to_string())}));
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
pub async fn verify(addr: Option<SocketAddr>, id: String) -> Result<(),String> {
    let mut l=link(addr).await?;
    event(json!({"event":"verification","app":app_info(&mut l,&id).await?}));
    Ok(())
}
fn profile_entitlements(data: &[u8]) -> Result<String,String> {
    let start=data.windows(6).position(|w|w==b"<plist").ok_or("invalid provisioning profile")?;
    let end=data.windows(8).rposition(|w|w==b"</plist>").ok_or("invalid provisioning profile")?+8;
    let v=plist::Value::from_reader_xml(&data[start..end]).map_err(phone::dbg)?;
    let e=v.as_dictionary().and_then(|d|d.get("Entitlements")).ok_or("missing entitlements")?;
    let mut out=Vec::new(); e.to_writer_xml(&mut out).map_err(phone::dbg)?;
    String::from_utf8(out).map_err(phone::dbg)
}
pub async fn install_bundle(addr: Option<SocketAddr>, path: String) -> Result<(),String> {
    let _device_operation = crate::device_lock::acquire()?;
    let bundle=Path::new(&path).canonicalize().map_err(phone::dbg)?;
    // Python has safely extracted and checked this directory before launching us.
    if !bundle.is_dir() {return Err("invalid bundle directory".into());}
    event(json!({"event":"stage","stage":"connecting"}));
    let mut l=link(addr).await?;
    let udid=prop(&l,"UniqueDeviceID");
    if udid.is_empty() {return Err("device did not provide its identifier".into());}
    if let Ok(expected)=std::env::var("ALTKEEPER_EXPECTED_UDID") {
        if expected!=udid {return Err("device_connection_failed".into());}
    }
    let account=apple::load_account(Path::new("."))?;
    let mut session=apple::open_session(Path::new("."),&account.apple_id,&account.password).await.map_err(|_|"account_verification_needed".to_string())?;
    let team=apple::pick_team(&mut session,account.team_id.as_deref(),false).await?;
    if let Ok(expected)=std::env::var("ALTKEEPER_EXPECTED_TEAM") {
        if expected!=team.team_id {return Err("account_verification_needed".into());}
    }
    let name=registration_name(&prop(&l,"DeviceName"),&prop(&l,"ProductType"));
    session.ensure_device_registered(&team,&name,&udid,None)
        .await.map_err(|error| {
            use std::os::unix::fs::OpenOptionsExt;
            use std::io::Write;
            if let Ok(mut file)=std::fs::OpenOptions::new().create(true).truncate(true)
                .write(true).mode(0o600).open("device-registration-error.private.log") {
                let _=write!(file,"{error:?}");
            }
            "device_registration_failed".to_string()
        })?;
    let devices=session.list_devices(&team,None).await.map_err(phone::dbg)?;
    let matched=devices.iter().find(|d|d.device_number==udid);
    let diag=json!({"device_count":devices.len(),"matched":matched.is_some(),"status":matched.and_then(|d|d.status.clone())});
    std::fs::write("device-registration.private.json",diag.to_string()).map_err(phone::dbg)?;
    let storage=Path::new("signing").join(&team.team_id);
    std::fs::create_dir_all(&storage).map_err(phone::dbg)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&storage,std::fs::Permissions::from_mode(0o700)).map_err(phone::dbg)?;
    let cert=CertificateIdentity::retrieve("iOS Application Manager",&account.apple_id,&mut session,
        &team,&FsStorage::new(storage),&MaxCertsBehavior::Error).await
        .map_err(|_|"certificate_unavailable_no_revocation".to_string())?;
    let mut app=Application::new(bundle.clone()).map_err(|_|"invalid_bundle".to_string())?;
    let mut id=app.main_bundle_id().map_err(phone::dbg)?;
    let candidate=scoped_bundle_id(&id,&team.team_id);
    let original_installed=app_info(&mut l,&id).await?.is_some();
    if !original_installed && app_info(&mut l,&candidate).await?.is_some() {
        app.update_bundle_id(&id,&candidate).map_err(phone::dbg)?;
        id=candidate.clone();
        app.bundle.write_info().map_err(phone::dbg)?;
        for extension in app.bundle.app_extensions() { extension.write_info().map_err(phone::dbg)?; }
    }
    event(json!({"event":"stage","stage":"signing","team":team.team_id,"bundle_id":id}));
    // Preserve bundle identifiers so updates do not silently create another app.
    let ids=match app.register_app_ids(&mut session,&team).await {
        Ok(ids)=>ids,
        Err(error)=>{
            let code=error.iter_reports().find_map(|node| {
                match node.downcast_current_context::<isideload::SideloadError>() {
                    Some(isideload::SideloadError::DeveloperError(code,_))=>Some(*code),
                    _=>None,
                }
            });
            private_registration_error(&format!("{error:?}"));
            // Retry only a confirmed identifier collision for a new installation.
            // Stable team suffixes reuse registrations on subsequent updates.
            if code==Some(9401) && !original_installed && id!=candidate {
                app.update_bundle_id(&id,&candidate).map_err(|_|"invalid_bundle".to_string())?;
                id=candidate;
                app.bundle.write_info().map_err(phone::dbg)?;
                for extension in app.bundle.app_extensions(){extension.write_info().map_err(phone::dbg)?;}
                event(json!({"event":"stage","stage":"signing","bundle_id":id}));
                app.register_app_ids(&mut session,&team).await.map_err(|error| {
                    let code=error.iter_reports().find_map(|node|match node.downcast_current_context::<isideload::SideloadError>() {
                        Some(isideload::SideloadError::DeveloperError(code,_))=>Some(*code), _=>None,
                    });
                    let text=format!("{error:?}"); private_registration_error(&text);
                    app_id_error_code(code,text.contains("Not enough available app IDs")).to_string()
                })?
            } else {
                return Err(app_id_error_code(code,format!("{error:?}").contains("Not enough available app IDs")).to_string());
            }
        }
    };
    let bundles=app.bundle.collect_bundles_sorted();
    for b in &bundles {
        let mut settings=sign::signing_settings(&cert).map_err(phone::dbg)?;
        if let Some(bid)=b.bundle_identifier() {
            if let Some(appid)=ids.iter().find(|a|a.identifier==bid) {
                use isideload::dev::app_ids::AppIdsApi;
                let profile=session.download_team_provisioning_profile(&team,appid,None).await
                    .map_err(|e|{ let path=Path::new("install-profile-error.private.log"); use std::os::unix::fs::OpenOptionsExt; if let Ok(mut f)=std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path){use std::io::Write; let _=writeln!(f,"{e:?}");} "profile_download_failed".to_string() })?;
                let profile_bytes: &[u8] = profile.encoded_profile.as_ref();
                std::fs::write(b.bundle_dir.join("embedded.mobileprovision"),profile_bytes).map_err(phone::dbg)?;
                settings.set_entitlements_xml(SettingsScope::Main,profile_entitlements(profile.encoded_profile.as_ref())?)
                    .map_err(phone::dbg)?;
            }
        }
        UnifiedSigner::new(settings).sign_path_in_place(&b.bundle_dir)
            .map_err(|_|"code_signing_failed".to_string())?;
    }
    // Nested frameworks and dylibs are signed deepest-first; app extensions
    // receive their own provisioning profile and entitlements.
    event(json!({"event":"stage","stage":"installing"}));
    isideload::sideload::install::install_app_rsd(&mut l.adapter,&mut l.hs,&bundle,|pct|{
        event(json!({"event":"progress","percent":pct}));
    }).await.map_err(|_|"device_installation_failed".to_string())?;
    event(json!({"event":"stage","stage":"verifying"}));
    let installed=app_info(&mut l,&id).await?.ok_or("installed_app_not_found")?;
    event(json!({"event":"installed","app":installed,"team":team.team_id}));
    Ok(())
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
}


/// Paired device inspection never contacts Apple or starts anisette.
async fn inspection(addr: Option<SocketAddr>) -> Result<Value,String> {
    let _operation=crate::device_lock::acquire()?;
    let mut l=link(addr).await?;
    let account=apple::read_account(Path::new("."));
    let team=account.as_ref().and_then(|a|a.team_id.as_deref());
    let mut profiles=crate::phone_profiles(&mut l).await?;
    let installed=phone::installed_bundle_ids(&mut l).await?;
    crate::profile::retain_installed_main(&mut profiles,&installed);
    let epoch=|d: Option<plist::Date>| d.and_then(|v|std::time::SystemTime::from(v).duration_since(std::time::UNIX_EPOCH).ok()).map(|v|v.as_secs());
    let apps:Vec<Value>=crate::profile::latest_by_bundle(profiles.iter().filter(|p|p.team_id.as_deref()==team && team.is_some()))
        .into_iter().map(|p|json!({"bundle":p.bundle_id,"label":p.bundle_id.as_deref().unwrap_or("").strip_suffix(&format!(".{}",team.unwrap_or(""))).unwrap_or(p.bundle_id.as_deref().unwrap_or("")),"created":epoch(p.created),"expires_at":epoch(p.expires),"expires":p.expires_text(),"days":p.days_left()})).collect();
    Ok(json!({"event":"inspection","device":{"udid":prop(&l,"UniqueDeviceID"),"model":prop(&l,"ProductType"),"name":prop(&l,"DeviceName"),"os":prop(&l,"ProductVersion")},"apps":apps}))
}
pub async fn inspect_device(addr: Option<SocketAddr>) -> Result<(),String> {
    event(inspection(addr).await?); Ok(())
}
pub async fn renew_device(addr: Option<SocketAddr>) -> Result<(),String> {
    let mut lines=Vec::new();
    renewal_progress(&mut lines,"Connecting to the phone...");
    let result=renew_device_inner(addr,&mut lines).await;
    if let Err(ref error)=result {lines.push(format!("Error: {error}"));crate::web::append_log(&lines,false);}
    result
}
async fn renew_device_inner(addr: Option<SocketAddr>,lines: &mut Vec<String>) -> Result<(),String> {
    let before=inspection(addr).await?;
    if before["apps"].as_array().is_none_or(|a|a.is_empty()) {return Err("no_installed_apps".into());}
    crate::cmd_renew(addr,false,true,3,&mut |s|renewal_progress(lines,s)).await?;
    renewal_progress(lines,"Final check on the phone:");
    let after=inspection(addr).await?;
    let verified=before["apps"].as_array().unwrap().iter().all(|old|after["apps"].as_array().unwrap().iter().any(|new|old["bundle"]==new["bundle"] && new["expires_at"].as_u64().zip(old["expires_at"].as_u64()).is_some_and(|(n,o)|n>o)));
    if !verified {return Err("renewal_verification_failed".into());}
    event(json!({"event":"renewal","verified":true,"apps":after["apps"]}));Ok(())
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
