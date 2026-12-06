//! Shared App Group used by the Hamster app and its keyboard extension.
use isideload::{
    dev::{
        app_groups::AppGroupsApi,
        app_ids::{AppId, Profile},
        developer_session::DeveloperSession,
        teams::DeveloperTeam,
    },
    sideload::bundle::Bundle,
};
use plist::Value;

pub const HAMSTER_BUNDLE: &str = "org.hamsterkeyboard.clipboardsync";
const BASE_GROUP: &str = "group.org.hamsterkeyboard.clipboardsync";
const INFO_KEY: &str = "HamsterAppGroupIdentifier";
const ENTITLEMENT: &str = "com.apple.security.application-groups";
const CONFIG_ERROR: &str = "app_group_configuration_invalid";
const PROFILE_ERROR: &str = "app_group_profile_mismatch";

pub fn group_for_team(team: &str) -> String {
    format!("{BASE_GROUP}.{team}")
}

fn is_hamster_host(bundle: &str, team: &str) -> bool {
    bundle == HAMSTER_BUNDLE
        || bundle
            .strip_suffix(team)
            .and_then(|base| base.strip_suffix('.'))
            == Some(HAMSTER_BUNDLE)
}

pub fn is_hamster_member(bundle: &str, team: &str) -> bool {
    is_hamster_host(
        bundle.strip_suffix(".HamsterKeyboard").unwrap_or(bundle),
        team,
    )
}

/// Only the dedicated host and its one keyboard can opt into this mapping.
/// Signing can be retried on an already prepared staging directory.
pub fn prepare_bundle(bundle: &mut Bundle, team: &str) -> Result<bool, String> {
    if !bundle.app_info.contains_key(INFO_KEY)
        && !bundle
            .app_extensions()
            .iter()
            .any(|ext| ext.app_info.contains_key(INFO_KEY))
    {
        if bundle
            .bundle_identifier()
            .is_some_and(|id| is_hamster_member(id, team))
        {
            return Err(CONFIG_ERROR.into());
        }
        return Ok(false);
    }
    let host = bundle.bundle_identifier().ok_or(CONFIG_ERROR)?;
    let [keyboard] = bundle.app_extensions() else {
        return Err(CONFIG_ERROR.into());
    };
    let expected_keyboard = format!("{host}.HamsterKeyboard");
    let point = keyboard
        .app_info
        .get("NSExtension")
        .and_then(Value::as_dictionary)
        .and_then(|extension| extension.get("NSExtensionPointIdentifier"))
        .and_then(Value::as_string);
    let group = group_for_team(team);
    let declaration = bundle.app_info.get(INFO_KEY).and_then(Value::as_string);
    if !is_hamster_host(host, team)
        || keyboard.bundle_identifier() != Some(expected_keyboard.as_str())
        || point != Some("com.apple.keyboard-service")
        || (declaration != Some(BASE_GROUP) && declaration != Some(group.as_str()))
        || keyboard.app_info.get(INFO_KEY).and_then(Value::as_string) != declaration
    {
        return Err(CONFIG_ERROR.into());
    }
    bundle
        .app_info
        .insert(INFO_KEY.to_owned(), Value::String(group.clone()));
    bundle.app_extensions_mut()[0]
        .app_info
        .insert(INFO_KEY.to_owned(), Value::String(group));
    Ok(true)
}

async fn ensure_member_group(
    session: &mut DeveloperSession,
    team: &DeveloperTeam,
    app_id: &mut AppId,
) -> Result<(), String> {
    if !is_hamster_member(&app_id.identifier, &team.team_id) {
        return Err(CONFIG_ERROR.into());
    }
    let expected = group_for_team(&team.team_id);
    let group = session
        .ensure_app_group(team, "Hamster Clipboard Sync", &expected, None)
        .await
        .map_err(|_| "app_group_authorization_failed")?;
    if group.identifier != expected {
        return Err("app_group_authorization_failed".into());
    }
    app_id
        .ensure_group_feature(session, team)
        .await
        .map_err(|_| "app_group_authorization_failed")?;
    session
        .assign_app_group(team, &group, app_id, None)
        .await
        .map_err(|_| "app_group_authorization_failed".to_string())
}

pub(crate) trait GroupProfileSource {
    async fn download(&mut self, team: &DeveloperTeam, id: &AppId) -> Result<Profile, String>;
    async fn authorize(&mut self, team: &DeveloperTeam, id: &mut AppId) -> Result<(), String>;
}

impl GroupProfileSource for DeveloperSession {
    async fn download(&mut self, team: &DeveloperTeam, id: &AppId) -> Result<Profile, String> {
        crate::apple::download_profile(self, team, id)
            .await
            .map_err(|_| "profile_download_failed".into())
    }

    async fn authorize(&mut self, team: &DeveloperTeam, id: &mut AppId) -> Result<(), String> {
        ensure_member_group(self, team, id).await
    }
}

/// A valid Apple profile already proves association. Only request a change
/// when an otherwise matching profile is missing the required group.
pub(crate) async fn member_profile(
    source: &mut impl GroupProfileSource,
    team: &DeveloperTeam,
    id: &mut AppId,
) -> Result<Profile, String> {
    let current = source.download(team, id).await?;
    let ent = member_entitlements(
        current.encoded_profile.as_ref(),
        &id.identifier,
        &team.team_id,
    )?;
    if contains_group(&ent, &team.team_id) {
        return Ok(current);
    }
    let authorization = source.authorize(team, id).await;
    // Also resolve "already associated" or a lost response by reading back
    // Apple's issued profile. A successful write alone cannot establish access.
    let refreshed = source.download(team, id).await?;
    match validate_profile(
        refreshed.encoded_profile.as_ref(),
        &id.identifier,
        &team.team_id,
    ) {
        Ok(()) => Ok(refreshed),
        Err(mismatch) => Err(authorization.err().unwrap_or(mismatch)),
    }
}

pub fn profile_plist(data: &[u8]) -> Result<Value, String> {
    let start = data
        .windows(6)
        .position(|w| w == b"<plist")
        .ok_or("invalid provisioning profile")?;
    let payload = &data[start..];
    let end = payload
        .windows(8)
        .position(|w| w == b"</plist>")
        .ok_or("invalid provisioning profile")?
        + 8;
    Value::from_reader_xml(&payload[..end]).map_err(|_| "invalid provisioning profile".into())
}

fn group_granted(ent: &Value, bundle: &str, team: &str) -> bool {
    member_identity(ent, bundle, team) && contains_group(ent, team)
}

fn member_identity(ent: &Value, bundle: &str, team: &str) -> bool {
    let app = format!("{team}.{bundle}");
    ent.as_dictionary().is_some_and(|d| {
        d.get("application-identifier").and_then(Value::as_string) == Some(app.as_str())
            && d.get("com.apple.developer.team-identifier")
                .and_then(Value::as_string)
                == Some(team)
    })
}

fn contains_group(ent: &Value, team: &str) -> bool {
    let group = group_for_team(team);
    ent.as_dictionary().is_some_and(|d| {
        d.get(ENTITLEMENT)
            .and_then(Value::as_array)
            .is_some_and(|groups| {
                groups
                    .iter()
                    .any(|value| value.as_string() == Some(group.as_str()))
            })
    })
}

fn member_entitlements(profile: &[u8], bundle: &str, team: &str) -> Result<Value, String> {
    let profile = profile_plist(profile).map_err(|_| PROFILE_ERROR)?;
    let root = profile.as_dictionary().ok_or(PROFILE_ERROR)?;
    let entitlements = root.get("Entitlements").ok_or(PROFILE_ERROR)?;
    let correct_team = root
        .get("TeamIdentifier")
        .and_then(Value::as_array)
        .is_some_and(|teams| teams.iter().any(|v| v.as_string() == Some(team)));
    if !correct_team
        || !is_hamster_member(bundle, team)
        || !member_identity(entitlements, bundle, team)
    {
        return Err(PROFILE_ERROR.into());
    }
    Ok(entitlements.clone())
}

fn approved_entitlements(profile: &[u8], bundle: &str, team: &str) -> Result<Value, String> {
    let ent = member_entitlements(profile, bundle, team)?;
    if !contains_group(&ent, team) {
        return Err(PROFILE_ERROR.into());
    }
    Ok(ent)
}

pub fn validate_profile(profile: &[u8], bundle: &str, team: &str) -> Result<(), String> {
    approved_entitlements(profile, bundle, team).map(|_| ())
}

pub fn signing_entitlements(profile: &[u8], bundle: &str, team: &str) -> Result<String, String> {
    let mut entitlements = approved_entitlements(profile, bundle, team)?;
    entitlements
        .as_dictionary_mut()
        .ok_or(PROFILE_ERROR)?
        .insert(
            ENTITLEMENT.to_string(),
            Value::Array(vec![Value::String(group_for_team(team))]),
        );
    let mut out = Vec::new();
    entitlements
        .to_writer_xml(&mut out)
        .map_err(|_| PROFILE_ERROR)?;
    String::from_utf8(out).map_err(|_| PROFILE_ERROR.into())
}

pub fn verify_signed_bundle(bundle: &Bundle, team: &str) -> Result<(), String> {
    let verify = || -> Option<()> {
        let raw_info = std::fs::read(bundle.bundle_dir.join("Info.plist")).ok()?;
        let info: plist::Dictionary = plist::from_bytes(&raw_info).ok()?;
        let id = info.get("CFBundleIdentifier")?.as_string()?;
        let executable = info.get("CFBundleExecutable")?.as_string()?;
        if Some(id) != bundle.bundle_identifier()
            || info.get(INFO_KEY)?.as_string()? != group_for_team(team)
            || std::path::Path::new(executable)
                .file_name()
                .and_then(|s| s.to_str())
                != Some(executable)
        {
            return None;
        }
        let profile = std::fs::read(bundle.bundle_dir.join("embedded.mobileprovision")).ok()?;
        validate_profile(&profile, id, team).ok()?;
        crate::manager::macho_has_entitlements(
            &bundle.bundle_dir.join(executable),
            true,
            |cpu, ent| {
                cpu == 0x0100_000c
                    && group_granted(ent, id, team)
                    && ent
                        .as_dictionary()
                        .and_then(|d| d.get(ENTITLEMENT))
                        .and_then(Value::as_array)
                        .is_some_and(|groups| groups.len() == 1)
            },
        )
        .then_some(())
    };
    verify().ok_or_else(|| "app_group_signature_mismatch".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    const TEAM: &str = "TESTTEAM01";
    const KEYBOARD: &str = "org.hamsterkeyboard.clipboardsync.HamsterKeyboard";

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("airdock-hamster-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn info(dir: &Path, id: &str, group: Option<&str>, keyboard: bool) {
        fs::create_dir_all(dir).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert("CFBundleExecutable".into(), "Executable".into());
        info.insert("CFBundleIdentifier".into(), id.into());
        if let Some(group) = group {
            info.insert(INFO_KEY.into(), group.into());
        }
        if keyboard {
            let mut extension = plist::Dictionary::new();
            extension.insert(
                "NSExtensionPointIdentifier".into(),
                "com.apple.keyboard-service".into(),
            );
            info.insert("NSExtension".into(), Value::Dictionary(extension));
        }
        Value::Dictionary(info)
            .to_file_binary(dir.join("Info.plist"))
            .unwrap();
    }

    fn profile(id: &str, groups: &[&str]) -> Vec<u8> {
        let mut ent = plist::Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            format!("{TEAM}.{id}").into(),
        );
        ent.insert("com.apple.developer.team-identifier".into(), TEAM.into());
        ent.insert(
            ENTITLEMENT.into(),
            Value::Array(groups.iter().map(|s| Value::from(*s)).collect()),
        );
        let mut root = plist::Dictionary::new();
        root.insert("TeamIdentifier".into(), Value::Array(vec![TEAM.into()]));
        root.insert("Entitlements".into(), Value::Dictionary(ent));
        let mut data = Vec::new();
        Value::Dictionary(root).to_writer_xml(&mut data).unwrap();
        data
    }

    struct TestPortal {
        responses: std::collections::VecDeque<Vec<u8>>,
        writes: usize,
        fail_write: bool,
    }

    impl GroupProfileSource for TestPortal {
        async fn download(&mut self, _: &DeveloperTeam, id: &AppId) -> Result<Profile, String> {
            Ok(Profile {
                encoded_profile: self
                    .responses
                    .pop_front()
                    .ok_or("unexpected download")?
                    .into(),
                app_id_id: id.app_id_id.clone(),
                filename: String::new(),
                provisioning_profile_id: String::new(),
                name: String::new(),
                status: String::new(),
                r#type: String::new(),
                distribution_method: String::new(),
                pro_pro_platorm: None,
                uuid: String::new(),
                date_expire: std::time::SystemTime::now().into(),
                managing_app: None,
                is_template_profile: false,
                is_team_profile: None,
                is_free_provisioning_profile: Some(true),
            })
        }
        async fn authorize(&mut self, _: &DeveloperTeam, _: &mut AppId) -> Result<(), String> {
            self.writes += 1;
            if self.fail_write {
                Err("assignment_failed".into())
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn reuses_existing_assignment_and_trusts_issued_profiles_after_a_write() {
        let team = DeveloperTeam {
            name: None,
            team_id: TEAM.into(),
            r#type: None,
            status: None,
        };
        let mut id = AppId {
            app_id_id: "test".into(),
            identifier: KEYBOARD.into(),
            name: String::new(),
            features: plist::Dictionary::new(),
            expiration_date: None,
        };
        let valid = profile(KEYBOARD, &[&group_for_team(TEAM)]);
        let missing = profile(KEYBOARD, &[]);
        for (responses, fail_write, writes, ok) in [
            (vec![valid.clone()], true, 0, true),
            (vec![missing.clone(), valid.clone()], false, 1, true),
            (vec![missing.clone(), valid], true, 1, true),
            (vec![missing.clone(), missing], false, 1, false),
            (vec![profile(HAMSTER_BUNDLE, &[])], false, 0, false),
        ] {
            let mut portal = TestPortal {
                responses: responses.into(),
                writes: 0,
                fail_write,
            };
            assert_eq!(
                member_profile(&mut portal, &team, &mut id).await.is_ok(),
                ok
            );
            assert_eq!(portal.writes, writes);
            assert!(portal.responses.is_empty());
        }
    }

    #[test]
    fn requires_matching_host_and_explicit_keyboard() {
        let f = Fixture::new();
        let extension = f.0.join("PlugIns/HamsterKeyboard.appex");
        info(&f.0, "org.example.ordinary", None, false);
        info(&extension, KEYBOARD, None, true);
        assert!(!prepare_bundle(&mut Bundle::new(f.0.clone()).unwrap(), TEAM).unwrap());
        info(&f.0, HAMSTER_BUNDLE, None, false);
        assert!(prepare_bundle(&mut Bundle::new(f.0.clone()).unwrap(), TEAM).is_err());
        info(&f.0, HAMSTER_BUNDLE, Some(BASE_GROUP), false);
        assert!(prepare_bundle(&mut Bundle::new(f.0.clone()).unwrap(), TEAM).is_err());
        info(&extension, KEYBOARD, Some("group.other"), true);
        assert!(prepare_bundle(&mut Bundle::new(f.0.clone()).unwrap(), TEAM).is_err());
        info(&extension, KEYBOARD, Some(BASE_GROUP), true);
        let mut host = Bundle::new(f.0.clone()).unwrap();
        assert!(prepare_bundle(&mut host, TEAM).unwrap());
        assert!(prepare_bundle(&mut host, TEAM).unwrap());
        for b in std::iter::once(&host).chain(host.app_extensions().iter()) {
            assert_eq!(
                b.app_info[INFO_KEY].as_string(),
                Some(group_for_team(TEAM).as_str())
            );
        }
        info(&f.0, "org.example.ordinary", Some(BASE_GROUP), false);
        assert!(prepare_bundle(&mut Bundle::new(f.0.clone()).unwrap(), TEAM).is_err());
    }

    #[test]
    fn profile_requires_exact_bundle_team_and_group() {
        let group = group_for_team(TEAM);
        for id in [
            HAMSTER_BUNDLE.to_string(),
            format!("{HAMSTER_BUNDLE}.{TEAM}.HamsterKeyboard"),
        ] {
            let p = profile(&id, &[&group, "group.unrelated"]);
            assert!(validate_profile(&p, &id, TEAM).is_ok());
            assert!(validate_profile(&p, &id, "OTHERTEAM1").is_err());
            assert!(validate_profile(&p, KEYBOARD, TEAM).is_err());
            assert!(validate_profile(&profile(&id, &["*"]), &id, TEAM).is_err());
            assert!(validate_profile(&profile(&id, &[]), &id, TEAM).is_err());
            let xml = signing_entitlements(&p, &id, TEAM).unwrap();
            let value = Value::from_reader_xml(xml.as_bytes()).unwrap();
            assert_eq!(
                value.as_dictionary().unwrap()[ENTITLEMENT]
                    .as_array()
                    .unwrap(),
                &vec![Value::String(group.clone())]
            );
        }
        assert!(validate_profile(b"malformed", HAMSTER_BUNDLE, TEAM).is_err());
        assert!(!is_hamster_member(
            &format!("{HAMSTER_BUNDLE}.{TEAM}.widget"),
            TEAM
        ));
    }

    // A thin arm64 Mach-O containing a standard XML entitlements signature slot.
    fn macho_with_entitlements(xml: &str) -> Vec<u8> {
        let ent_len = 8 + xml.len() as u32;
        let sig_len = 20 + ent_len;
        let mut out = Vec::new();
        for field in [
            0xfeed_facfu32,
            0x0100_000c,
            0,
            2,
            1,
            16,
            0,
            0,
            0x1d,
            16,
            48,
            sig_len,
        ] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        for field in [0xfade_0cc0, sig_len, 1, 5, 20, 0xfade_7171, ent_len] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out.extend_from_slice(xml.as_bytes());
        out
    }

    fn universal(slices: &[Vec<u8>], wide: bool) -> Vec<u8> {
        let stride = if wide { 32 } else { 20 };
        let mut offset = 8 + stride * slices.len();
        let mut result = Vec::new();
        result.extend_from_slice(&(if wide { 0xcafe_babfu32 } else { 0xcafe_babe }).to_be_bytes());
        result.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for slice in slices {
            for field in [&slice[4..8], &slice[8..12]] {
                result.extend_from_slice(
                    &u32::from_le_bytes(field.try_into().unwrap()).to_be_bytes(),
                );
            }
            if wide {
                result.extend_from_slice(&(offset as u64).to_be_bytes());
                result.extend_from_slice(&(slice.len() as u64).to_be_bytes());
                result.extend_from_slice(&[0; 8]);
            } else {
                result.extend_from_slice(&(offset as u32).to_be_bytes());
                result.extend_from_slice(&(slice.len() as u32).to_be_bytes());
                result.extend_from_slice(&[0; 4]);
            }
            offset += slice.len();
        }
        for slice in slices {
            result.extend_from_slice(slice);
        }
        result
    }

    #[test]
    fn verifies_every_arm64_slice_in_universal_binaries() {
        let f = Fixture::new();
        let group = group_for_team(TEAM);
        let xml = signing_entitlements(&profile(KEYBOARD, &[&group]), KEYBOARD, TEAM).unwrap();
        let arm64 = macho_with_entitlements(&xml);
        let mut arm64e = arm64.clone();
        arm64e[8..12].copy_from_slice(&2u32.to_le_bytes());
        let mut intel = arm64.clone();
        intel[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        let mut wrong = macho_with_entitlements(
            &signing_entitlements(&profile(HAMSTER_BUNDLE, &[&group]), HAMSTER_BUNDLE, TEAM)
                .unwrap(),
        );
        wrong[8..12].copy_from_slice(&2u32.to_le_bytes());
        let executable = f.0.join("Executable");
        for wide in [false, true] {
            for (slices, ok) in [
                (vec![intel.clone(), arm64.clone(), arm64e.clone()], true),
                (vec![arm64.clone(), wrong.clone()], false),
                (vec![intel.clone()], false),
            ] {
                fs::write(&executable, universal(&slices, wide)).unwrap();
                assert_eq!(
                    crate::manager::macho_has_entitlements(&executable, true, |cpu, ent| cpu
                        == 0x0100_000c
                        && group_granted(ent, KEYBOARD, TEAM)),
                    ok
                );
            }
        }
    }

    #[test]
    fn verifies_installer_output_on_disk_and_rejects_crossed_profiles_or_signatures() {
        let f = Fixture::new();
        let extension = f.0.join("PlugIns/HamsterKeyboard.appex");
        let group = group_for_team(TEAM);
        for (dir, id, keyboard) in [(&f.0, HAMSTER_BUNDLE, false), (&extension, KEYBOARD, true)] {
            info(dir, id, Some(&group), keyboard);
            let data = profile(id, &[&group]);
            let xml = signing_entitlements(&data, id, TEAM).unwrap();
            fs::write(dir.join("embedded.mobileprovision"), data).unwrap();
            fs::write(dir.join("Executable"), macho_with_entitlements(&xml)).unwrap();
        }
        let host = Bundle::new(f.0.clone()).unwrap();
        for b in std::iter::once(&host).chain(host.app_extensions().iter()) {
            verify_signed_bundle(b, TEAM).unwrap();
        }
        let keyboard = &host.app_extensions()[0];
        let mut wrong_arch = fs::read(extension.join("Executable")).unwrap();
        wrong_arch[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        fs::write(extension.join("Executable"), wrong_arch).unwrap();
        assert!(verify_signed_bundle(keyboard, TEAM).is_err());
        fs::copy(f.0.join("Executable"), extension.join("Executable")).unwrap();
        assert!(verify_signed_bundle(keyboard, TEAM).is_err());
        fs::copy(
            extension.join("embedded.mobileprovision"),
            f.0.join("embedded.mobileprovision"),
        )
        .unwrap();
        assert!(verify_signed_bundle(&host, TEAM).is_err());
    }
}
