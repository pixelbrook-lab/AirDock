use crate::{app_groups, profile::PhoneProfile};
use std::collections::BTreeMap;

pub struct RenewalBatch<'a> {
    pub main_id: Option<&'a str>,
    members: Vec<&'a PhoneProfile>,
}

fn due(p: &PhoneProfile, force: bool, min_days: i64) -> bool {
    force
        || p.expires.is_none_or(|d| {
            std::time::SystemTime::from(d)
                .duration_since(std::time::SystemTime::now())
                .map_or(true, |left| {
                    left.as_secs() <= (min_days.max(0) as u64).saturating_mul(86400)
                })
        })
}

/// iOS can retain several profiles for a bundle. Check the newest one for
/// each member and the exact replacement bytes that were sent.
pub fn verify_installed_pair(
    main: &str,
    team: &str,
    actual: &[Vec<u8>],
    replacements: &[Vec<u8>],
) -> Result<(), String> {
    if !replacements.iter().all(|new| actual.contains(new)) {
        return Err("hamster_renewal_readback_failed".into());
    }
    let keyboard = format!("{main}.HamsterKeyboard");
    for id in [main, keyboard.as_str()] {
        let current = actual
            .iter()
            .filter_map(|raw| {
                let p = crate::profile::parse(raw)?;
                (p.team_id.as_deref() == Some(team) && p.bundle_id.as_deref() == Some(id))
                    .then_some((p.expires.map(std::time::SystemTime::from), raw))
            })
            .max_by_key(|(expiry, _)| *expiry);
        let (_, raw) = current.ok_or("hamster_renewal_readback_failed")?;
        app_groups::validate_profile(raw, id, team)?;
    }
    Ok(())
}

/// Finish unrelated renewals independently. A Hamster pair is checked together
/// even when only one profile is close to expiring.
pub fn batches<'a>(
    latest: Vec<&'a PhoneProfile>,
    team: &str,
    force: bool,
    min_days: i64,
) -> Vec<RenewalBatch<'a>> {
    let mut ordinary = Vec::new();
    let mut pairs: BTreeMap<&str, Vec<&PhoneProfile>> = BTreeMap::new();
    for p in latest {
        let Some(bundle) = p.bundle_id.as_deref() else {
            continue;
        };
        if app_groups::is_hamster_member(bundle, team) {
            let main = bundle.strip_suffix(".HamsterKeyboard").unwrap_or(bundle);
            pairs.entry(main).or_default().push(p);
        } else if due(p, force, min_days) {
            ordinary.push(p);
        }
    }
    let mut result = Vec::new();
    if !ordinary.is_empty() {
        result.push(RenewalBatch {
            main_id: None,
            members: ordinary,
        });
    }
    for (main, members) in pairs {
        if members.iter().any(|p| due(p, force, min_days)) {
            result.push(RenewalBatch {
                main_id: Some(main),
                members,
            });
        }
    }
    result
}

impl<'a> RenewalBatch<'a> {
    pub fn targets(
        self,
        team: &str,
        force: bool,
        min_days: i64,
        current_bytes: &std::collections::HashMap<&str, &[u8]>,
    ) -> Result<Vec<&'a PhoneProfile>, String> {
        let Some(main) = self.main_id else {
            return Ok(self.members);
        };
        let keyboard = format!("{main}.HamsterKeyboard");
        let mut targets = Vec::new();
        for id in [main, keyboard.as_str()] {
            let p = self
                .members
                .iter()
                .copied()
                .find(|p| p.bundle_id.as_deref() == Some(id))
                .ok_or("hamster_renewal_pair_incomplete")?;
            let cached = current_bytes
                .get(p.uuid.as_str())
                .ok_or("installed_profile_missing")?;
            if due(p, force, min_days) || app_groups::validate_profile(cached, id, team).is_err() {
                targets.push(p);
            }
        }
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile;
    use std::collections::HashMap;
    use std::time::{Duration, SystemTime};

    const TEAM: &str = "ABCDE12345";

    fn record(id: &str, days: u64, group: &str) -> (PhoneProfile, Vec<u8>) {
        let expires = plist::Date::from(SystemTime::now() + Duration::from_secs(days * 86_400));
        let raw = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>UUID</key><string>fixture-{id}</string>
<key>TeamIdentifier</key><array><string>{TEAM}</string></array>
<key>ExpirationDate</key><date>{}</date>
<key>Entitlements</key><dict>
<key>application-identifier</key><string>{TEAM}.{id}</string>
<key>com.apple.developer.team-identifier</key><string>{TEAM}</string>
<key>com.apple.security.application-groups</key><array><string>{group}</string></array>
</dict></dict></plist>"#,
            expires.to_xml_format()
        )
        .into_bytes();
        (profile::parse(&raw).unwrap(), raw)
    }

    #[test]
    fn repairs_one_member_and_keeps_a_fresh_authorized_partner() {
        let group = app_groups::group_for_team(TEAM);
        let main = format!("{}.{TEAM}", app_groups::HAMSTER_BUNDLE);
        let keyboard = format!("{main}.HamsterKeyboard");
        for (partner_group, count) in [(group.as_str(), 1), ("group.other", 2)] {
            let app = record(&main, 1, &group);
            let ext = record(&keyboard, 6, partner_group);
            let fixture = HashMap::from([
                (app.0.uuid.as_str(), app.1.as_slice()),
                (ext.0.uuid.as_str(), ext.1.as_slice()),
            ]);
            let mut planned = batches(vec![&app.0, &ext.0], TEAM, false, 3);
            assert_eq!(planned.len(), 1);
            let targets = planned
                .pop()
                .unwrap()
                .targets(TEAM, false, 3, &fixture)
                .unwrap();
            assert_eq!(targets.len(), count);
            assert_eq!(targets[0].bundle_id.as_deref(), Some(main.as_str()));
        }
    }

    #[test]
    fn missing_keyboard_is_detected_without_blocking_the_unrelated_batch() {
        let group = app_groups::group_for_team(TEAM);
        let app = record(app_groups::HAMSTER_BUNDLE, 1, &group);
        let ordinary = record("org.example.reader", 1, "group.reader");
        let current = record("org.example.notes", 6, "group.notes");
        let fixture = HashMap::from([(app.0.uuid.as_str(), app.1.as_slice())]);
        let mut planned =
            batches(vec![&app.0, &ordinary.0, &current.0], TEAM, false, 3).into_iter();
        let standalone = planned
            .next()
            .unwrap()
            .targets(TEAM, false, 3, &fixture)
            .unwrap();
        assert_eq!(standalone.len(), 1);
        assert_eq!(standalone[0].bundle_id, ordinary.0.bundle_id);
        assert_eq!(
            planned
                .next()
                .unwrap()
                .targets(TEAM, false, 3, &fixture)
                .err()
                .as_deref(),
            Some("hamster_renewal_pair_incomplete")
        );
        assert!(planned.next().is_none());
        assert!(batches(vec![&current.0], TEAM, false, 3).is_empty());
    }

    #[test]
    fn readback_requires_the_sent_profiles_and_the_latest_authorized_pair() {
        let group = app_groups::group_for_team(TEAM);
        let main = app_groups::HAMSTER_BUNDLE;
        let ext = format!("{main}.HamsterKeyboard");
        let app = record(main, 6, &group).1;
        let keyboard = record(&ext, 6, &group).1;
        let old = record(&ext, 1, "group.old").1;
        let replacements = vec![app.clone(), keyboard.clone()];
        let mut actual = vec![old, app];
        assert!(verify_installed_pair(main, TEAM, &actual, &replacements).is_err());
        actual.push(keyboard);
        assert!(verify_installed_pair(main, TEAM, &actual, &replacements).is_ok());
        actual.push(record(&ext, 9, "group.other").1);
        assert!(verify_installed_pair(main, TEAM, &actual, &replacements).is_err());
    }
}
