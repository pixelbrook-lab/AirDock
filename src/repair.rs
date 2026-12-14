//! Explicit, profile-only recovery for a verified application that is still installed.
//! Never revoke certificates, uninstall an app, delete profiles or substitute a bundle ID.
use crate::{app_groups, apple, inventory, manager, phone, profile, renewal, PAIRING_FILE};
use isideload::{sideload::cert_identity::CertificateIdentity, util::fs_storage::FsStorage};
use serde_json::Value;
use std::{
    net::SocketAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn allows(grant: &plist::Value, need: &plist::Value) -> bool {
    if let (Some(a), Some(b)) = (grant.as_string(), need.as_string()) {
        return a == b || a.strip_suffix('*').is_some_and(|p| b.starts_with(p));
    }
    if let (Some(a), Some(b)) = (grant.as_array(), need.as_array()) {
        return b.iter().all(|item| a.iter().any(|g| allows(g, item)));
    }
    if let (Some(a), Some(b)) = (grant.as_dictionary(), need.as_dictionary()) {
        return b
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|g| allows(g, v)));
    }
    grant == need
}

fn verify_grants(
    root: &plist::Value,
    team: &str,
    id: &str,
    udid: &str,
    cert: &[u8],
    required: Option<&plist::Dictionary>,
) -> Result<(), String> {
    let d = root.as_dictionary().ok_or("recovery_invalid_profile")?;
    let includes = |key: &str, needle: &str| {
        d.get(key)
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|v| v.as_string() == Some(needle)))
    };
    if !includes("TeamIdentifier", team) || !includes("ProvisionedDevices", udid) {
        return Err("recovery_profile_device_or_team".into());
    }
    if cert.is_empty()
        || !d
            .get("DeveloperCertificates")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.iter().any(|v| v.as_data() == Some(cert)))
    {
        return Err("recovery_certificate_mismatch".into());
    }
    let ent = d
        .get("Entitlements")
        .and_then(|v| v.as_dictionary())
        .ok_or("recovery_missing_entitlements")?;
    let app_id = format!("{team}.{id}");
    if ent
        .get("application-identifier")
        .and_then(|v| v.as_string())
        != Some(&app_id)
        || ent
            .get("com.apple.developer.team-identifier")
            .and_then(|v| v.as_string())
            != Some(team)
    {
        return Err("recovery_profile_identity".into());
    }
    if let Some(required) = required {
        for (key, need) in required {
            if need.as_boolean() == Some(false) {
                continue;
            }
            if !ent.get(key).is_some_and(|g| allows(g, need)) {
                return Err("recovery_entitlements_mismatch".into());
            }
        }
    }
    Ok(())
}

fn check_installed<'a>(
    record: &inventory::Entry,
    app: &'a plist::Value,
) -> Result<&'a plist::Dictionary, String> {
    if !record.matches_version(app) {
        return Err("recovery_app_changed".into());
    }
    let ent = inventory::entitlements(app).ok_or("recovery_installed_entitlements_unavailable")?;
    if ent
        .get("application-identifier")
        .and_then(|v| v.as_string())
        != Some(&format!("{}.{}", record.team, record.bundle))
    {
        return Err("recovery_installed_identity".into());
    }
    Ok(ent)
}

pub async fn recover(
    addr: SocketAddr,
    opts: &phone::ConnectOptions,
    bundle: &str,
    say: &mut (dyn FnMut(&str) + Send),
) -> Result<Value, String> {
    let _op = crate::device_lock::acquire()?;
    let device = opts
        .expected_udid
        .as_deref()
        .filter(|v| !v.is_empty() && opts.strict_target)
        .ok_or("recovery_requires_verified_device")?;
    let dir = Path::new(".");
    let acc = apple::load_account(dir)?;
    let team_id = acc
        .team_id
        .as_deref()
        .ok_or("account_verification_needed")?;
    let db = inventory::Inventory::read(dir)?;
    let record = db
        .find(device, team_id, bundle)
        .ok_or("recovery_unknown_app")?;
    let mut link = phone::connect_with(addr, PAIRING_FILE, opts).await?;
    let apps = phone::installed_apps(&mut link).await?;
    let required = check_installed(record, apps.get(bundle).ok_or("installed_app_not_found")?)?;
    let before = link.misagent.copy_all().await.map_err(phone::dbg)?;
    let old = before
        .iter()
        .map(|b| profile::parse(b).ok_or("recovery_unreadable_profiles"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut missing = Vec::new();
    for (id, member) in &record.members {
        if id != bundle && !id.starts_with(&format!("{bundle}.")) {
            return Err("recovery_invalid_member".into());
        }
        if old
            .iter()
            .any(|p| p.bundle_id.as_deref() == Some(id) && p.team_id.as_deref() == Some(team_id))
        {
            continue;
        }
        if id != bundle && !app_groups::is_hamster_member(id, team_id) {
            return Err("recovery_extension_needs_reinstall".into());
        }
        missing.push((id, member));
    }
    if missing.is_empty() {
        return Err("recovery_no_longer_missing".into());
    }
    drop(link);
    say("已核对设备、安装版本及原签名标识，正在检查原有证书。");
    apple::set_interactive(false);
    let mut sess = apple::open_session(dir, &acc.apple_id, &acc.password).await?;
    let team = apple::pick_team(&mut sess, Some(team_id), false).await?;
    let storage = FsStorage::new(dir.join("signing").join(team_id));
    let cert = CertificateIdentity::existing_der(&acc.apple_id, &mut sess, &team, &storage)
        .await
        .map_err(|_| "recovery_certificate_lookup_failed")?
        .ok_or("certificate_unavailable_no_revocation")?;
    let ids = apple::app_ids(&mut sess, &team).await?;
    let mut replacements = Vec::new();
    let paired = app_groups::is_hamster_member(bundle, team_id);
    for (id, member) in missing {
        let high_memory = member.high_memory
            || (id == bundle
                && required
                    .get("com.apple.developer.kernel.increased-memory-limit")
                    .and_then(|v| v.as_boolean())
                    == Some(true));
        let expected = profile::PhoneProfile {
            uuid: String::new(),
            name: String::new(),
            team_id: Some(team_id.into()),
            bundle_id: Some(id.clone()),
            created: None,
            expires: member
                .expires_at
                .map(|s| plist::Date::from(UNIX_EPOCH + std::time::Duration::from_secs(s))),
            increased_memory_limit: high_memory,
        };
        let bytes = crate::prepare_renewal(&mut sess, &team, &ids, &expected, paired, say).await?;
        let profile = profile::parse(&bytes).ok_or("recovery_invalid_profile")?;
        if !profile.created.zip(profile.expires).is_some_and(|(c, e)| {
            SystemTime::from(e) > SystemTime::now() && SystemTime::from(c) < SystemTime::from(e)
        }) || (high_memory && !profile.increased_memory_limit)
        {
            return Err("recovery_invalid_dates_or_capabilities".into());
        }
        let root = app_groups::profile_plist(&bytes)?;
        verify_grants(
            &root,
            team_id,
            id,
            device,
            &cert,
            (id == bundle).then_some(required),
        )?;
        replacements.push(bytes);
    }
    say("新描述文件已核对设备、团队、证书、应用标识及权限，准备写入。");
    let mut link = phone::connect_with(addr, PAIRING_FILE, opts).await?;
    let fresh = phone::installed_apps(&mut link).await?;
    if check_installed(record, fresh.get(bundle).ok_or("installed_app_not_found")?)? != required {
        return Err("recovery_app_changed".into());
    }
    let current = link.misagent.copy_all().await.map_err(phone::dbg)?;
    if current.len() != before.len() || !before.iter().all(|v| current.contains(v)) {
        return Err("recovery_state_changed".into());
    }
    for bytes in &replacements {
        link.misagent
            .install(bytes.clone())
            .await
            .map_err(|_| "recovery_write_unconfirmed")?;
    }
    let actual = link.misagent.copy_all().await.map_err(phone::dbg)?;
    if !replacements
        .iter()
        .chain(&before)
        .all(|p| actual.contains(p))
    {
        return Err("recovery_readback_failed".into());
    }
    if paired {
        renewal::verify_installed_pair(bundle, team_id, &actual, &replacements)?;
    }
    let after = manager::inspect_link(&mut link, true).await?;
    if !after["apps"].as_array().is_some_and(|rows| {
        rows.iter().any(|a| {
            a["bundle"] == bundle
                && a["status"] == "valid"
                && a["version"] == record.version
                && a["build"] == record.build
        })
    }) {
        return Err("recovery_readback_failed".into());
    }
    say("设备回读确认补签成功，原有应用和其他描述文件均已保留。");
    Ok(after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::{Dictionary, Value as P};
    fn grants() -> P {
        let mut ent = Dictionary::new();
        ent.insert("application-identifier".into(), "TEAM.app".into());
        ent.insert("com.apple.developer.team-identifier".into(), "TEAM".into());
        ent.insert(
            "keychain-access-groups".into(),
            P::Array(vec!["TEAM.*".into()]),
        );
        let mut d = Dictionary::new();
        d.insert("TeamIdentifier".into(), P::Array(vec!["TEAM".into()]));
        d.insert("ProvisionedDevices".into(), P::Array(vec!["DEVICE".into()]));
        d.insert(
            "DeveloperCertificates".into(),
            P::Array(vec![P::Data(vec![1, 2, 3])]),
        );
        d.insert("Entitlements".into(), P::Dictionary(ent));
        P::Dictionary(d)
    }
    #[test]
    fn no_recovery_with_wrong_device_team_app_or_certificate() {
        let root = grants();
        let verify = |team: &str, id: &str, dev: &str, cert: &[u8]| {
            verify_grants(&root, team, id, dev, cert, None)
        };
        assert!(verify("TEAM", "app", "DEVICE", &[1, 2, 3]).is_ok());
        assert!(verify("TEAM", "app", "OTHER", &[1, 2, 3]).is_err());
        assert!(verify("OTHER", "app", "DEVICE", &[1, 2, 3]).is_err());
        assert!(verify("TEAM", "other", "DEVICE", &[1, 2, 3]).is_err());
        assert!(verify("TEAM", "app", "DEVICE", &[1, 2, 4]).is_err());
    }
    #[test]
    fn memory_and_keychain_entitlements_must_be_granted() {
        let mut root = grants();
        let mut needed = Dictionary::new();
        let check =
            |r: &P, n: &Dictionary| verify_grants(r, "TEAM", "app", "DEVICE", &[1, 2, 3], Some(n));
        needed.insert(
            "keychain-access-groups".into(),
            P::Array(vec!["TEAM.app".into()]),
        );
        assert!(check(&root, &needed).is_ok());
        let k = "com.apple.developer.kernel.increased-memory-limit";
        needed.insert(k.into(), true.into());
        assert!(check(&root, &needed).is_err());
        root.as_dictionary_mut()
            .unwrap()
            .get_mut("Entitlements")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert(k.into(), true.into());
        assert!(check(&root, &needed).is_ok());
        needed.insert(
            "keychain-access-groups".into(),
            P::Array(vec!["OTHER.app".into()]),
        );
        assert!(check(&root, &needed).is_err());
    }
}
