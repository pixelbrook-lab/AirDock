//! Login Apple ID (anisette e 2FA) e chiamate ai servizi sviluppatori:
//! elenco di team e App ID, download dei profili di provisioning.
//!
//! Non crea né revoca certificati: legge soltanto e scarica profili.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_ids::{AppId, AppIdsApi, Profile},
        developer_session::DeveloperSession,
        device_type::DeveloperDeviceType,
        teams::{DeveloperTeam, TeamsApi},
    },
    util::fs_storage::FsStorage,
};
use serde::{Deserialize, Serialize};

use crate::phone::dbg;


/// Extract server error numbers without persisting report attachments or headers.
pub fn failure_code(text: &str) -> Option<String> {
    for prefix in ["Apple error code ", "Auth error ", "Developer error ", "AuthWithMessage(", "DeveloperError("] {
        if let Some(tail)=text.split(prefix).nth(1) {
            let digits:String=tail.chars().take_while(|c|c.is_ascii_digit() || *c=='-').collect();
            if digits.parse::<i64>().is_ok() {return Some(digits);}
        }
    }
    None
}
fn safe_apple_error(error: &(impl std::fmt::Display + std::fmt::Debug)) -> String {
    let report=format!("{error:?}");
    if let Some(code)=failure_code(&report).or_else(||failure_code(&error.to_string())) {return format!("Apple error code {code}");}
    for kind in ["TimedOut", "ConnectionRefused", "Tls", "AnisetteNotProvisioned"] {
        if report.contains(kind) {return format!("Apple request failed: {kind}");}
    }
    "Apple request failed; no server error code was returned".into()
}

const ACCOUNT_FILE: &str = "account.json";
const STATE_DIR: &str = "state";

/// Se `true` la callback 2FA chiede il codice sul terminale, altrimenti fallisce
/// (un servizio non presidiato non può inserire codici).
static INTERACTIVE: AtomicBool = AtomicBool::new(false);

pub fn set_interactive(on: bool) {
    INTERACTIVE.store(on, Ordering::SeqCst);
}

#[derive(Serialize, Deserialize)]
pub struct Account {
    pub apple_id: String,
    /// Vuota se l'utente ha scelto di non salvarla.
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub team_id: Option<String>,
}

pub fn load_account(dir: &Path) -> Result<Account, String> {
    let raw = std::fs::read_to_string(dir.join(ACCOUNT_FILE))
        .map_err(|_| "manca account.json: esegui prima `altkeeper login <apple-id>`".to_string())?;
    let acc: Account = serde_json::from_str(&raw).map_err(dbg)?;
    if acc.password.is_empty() {
        return Err("password non salvata: rifai `altkeeper login` e scegli di salvarla".into());
    }
    Ok(acc)
}

pub fn save_account(dir: &Path, acc: &Account) -> Result<(), String> {
    let path = dir.join(ACCOUNT_FILE);
    let data = serde_json::to_vec_pretty(acc).map_err(dbg)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(dbg)?;
    f.write_all(&data).map_err(dbg)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(dbg)
}

/// Legge l'account salvato senza pretendere la password (serve a mostrarne lo stato).
pub fn read_account(dir: &Path) -> Option<Account> {
    let raw = std::fs::read_to_string(dir.join(ACCOUNT_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Cosa risponde chi usa la pagina web quando Apple chiede il codice 2FA.
pub enum TfaAnswer {
    Code(String),
    Resend,
}

/// Ponte tra il login (che chiede il codice 2FA) e la pagina web (che lo raccoglie).
#[derive(Default)]
pub struct TfaChannel {
    /// Il login sta aspettando un codice.
    pub asking: AtomicBool,
    /// Perché l'ultimo codice non è andato bene, se è il caso.
    pub last_error: Mutex<Option<String>>,
    tx: Mutex<Option<tokio::sync::oneshot::Sender<TfaAnswer>>>,
}

impl TfaChannel {
    /// Consegna la risposta al login in attesa. `false` se nessuno stava aspettando.
    pub fn answer(&self, answer: TfaAnswer) -> bool {
        let tx = self.tx.lock().unwrap().take();
        tx.map(|t| t.send(answer).is_ok()).unwrap_or(false)
    }
}

/// Il server anisette da usare: `None` = quello pubblico di isideload. Con
/// `ALTKEEPER_ANISETTE_URL` se ne può usare uno proprio (per esempio `anisette-v3-server`),
/// invece di pesare su un servizio di terzi.
pub fn anisette_url(value: Option<&str>) -> Result<Option<String>, String> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(u) if u.starts_with("https://") || u.starts_with("http://") => {
            Ok(Some(u.trim_end_matches('/').to_string()))
        }
        Some(_) => Err("ALTKEEPER_ANISETTE_URL deve iniziare con http:// o https://".into()),
    }
}

/// L'identità anisette del "dispositivo" resta su disco (`state/`): dopo il primo codice 2FA
/// Apple di solito non lo richiede più.
fn state_dir(dir: &Path) -> std::path::PathBuf {
    dir.join(match crate::env::var("ANISETTE_MODE").as_deref() {
        Some("local") => "state-local",
        Some("remote-windows") => "state-remote-windows",
        _ => STATE_DIR,
    })
}

fn anisette_provider(dir: &Path) -> Result<RemoteV3AnisetteProvider, String> {
    let state = state_dir(dir);
    std::fs::create_dir_all(&state).map_err(dbg)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).map_err(dbg)?;
    let mut provider = RemoteV3AnisetteProvider::default().map_err(|e| e.to_string())?;
    if let Some(url) = anisette_url(crate::env::var("ANISETTE_URL").as_deref())? {
        provider = provider.set_url(&url);
    }
    Ok(provider
        .set_storage(Box::new(FsStorage::new(state)))
        .set_serial_number("2".to_string()))
}

#[derive(Serialize, Deserialize)]
struct SavedDeveloperSession {
    apple_id: String,
    machine: Vec<u8>,
    provider_url: Option<String>,
    token: String,
    adsid: String,
    duration: u64,
    expiry: u64,
}

fn machine_identity(dir: &Path) -> Option<Vec<u8>> {
    let value: plist::Value = plist::from_bytes(&std::fs::read(state_dir(dir).join("anisette_state")).ok()?).ok()?;
    Some(value.as_dictionary()?.get("keychain_identifier")?.as_data()?.to_vec())
}

fn session_usable(saved: &SavedDeveloperSession, apple_id: &str, machine: &[u8], url: &Option<String>, now: u64) -> bool {
    let expiry_seconds = if saved.expiry > 100_000_000_000 { saved.expiry / 1000 } else { saved.expiry };
    saved.apple_id.eq_ignore_ascii_case(apple_id.trim()) && saved.machine == machine
        && saved.provider_url == *url && !saved.token.is_empty() && !saved.adsid.is_empty()
        && expiry_seconds > now.saturating_add(60)
}

fn save_developer_session(dir: &Path, apple_id: &str, session: &DeveloperSession) -> Result<(), String> {
    let machine = machine_identity(dir).ok_or("Cannot persist a session without the registered machine identity")?;
    let (token, adsid) = session.credentials_for_storage();
    let saved = SavedDeveloperSession {
        apple_id: apple_id.trim().into(), machine,
        provider_url: anisette_url(crate::env::var("ANISETTE_URL").as_deref())?,
        token: token.token, adsid, duration: token.duration, expiry: token.expiry,
    };
    let path = state_dir(dir).join("developer-session.json");
    let temporary = path.with_extension("new");
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary).map_err(dbg)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(dbg)?;
    file.write_all(&serde_json::to_vec(&saved).map_err(dbg)?).map_err(dbg)?;
    file.sync_all().map_err(dbg)?;
    std::fs::rename(temporary, path).map_err(dbg)
}

/// Restore an already provisioned identity in memory. Checking an account must
/// never create a new identity, rewrite state on disk, or fall back to login.
fn cached_anisette_provider(
    raw: &[u8],
    url: Option<&str>,
) -> Option<RemoteV3AnisetteProvider> {
    use isideload::anisette::remote_v3::DEFAULT_ANISETTE_V3_URL;
    use isideload::util::storage::InMemoryStorage;

    let value: plist::Value = plist::from_bytes(raw).ok()?;
    let state = value.as_dictionary()?;
    let identifier = state.get("keychain_identifier")?.as_data()?;
    if identifier.len() != 16 || state.get("adi_pb")?.as_data()?.is_empty() {
        return None;
    }
    let mut provider = RemoteV3AnisetteProvider::new(
        url.unwrap_or(DEFAULT_ANISETTE_V3_URL),
        Box::new(InMemoryStorage::new()),
        "2".to_string(),
    ).ok()?;
    provider.state = Some(plist::from_bytes(raw).ok()?);
    Some(provider)
}

enum CachedSessionUse { Renewal, ReadOnlyQuota }

async fn restore_developer_session(dir: &Path, apple_id: &str, usage: CachedSessionUse) -> Option<DeveloperSession> {
    use isideload::{anisette::AnisetteDataGenerator, auth::{apple_account::AppToken, grandslam::GrandSlam}};
    let raw = std::fs::read(state_dir(dir).join("developer-session.json")).ok()?;
    let saved: SavedDeveloperSession = serde_json::from_slice(&raw).ok()?;
    let url = anisette_url(crate::env::var("ANISETTE_URL").as_deref()).ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    let machine = machine_identity(dir)?;
    if !session_usable(&saved, apple_id, &machine, &url, now) { return None; }
    let provider = match usage {
        CachedSessionUse::Renewal => anisette_provider(dir).ok()?,
        CachedSessionUse::ReadOnlyQuota => {
            let raw = std::fs::read(state_dir(dir).join("anisette_state")).ok()?;
            let provider = cached_anisette_provider(&raw, url.as_deref())?;
            if provider.state.as_ref()?.keychain_identifier.as_slice() != machine { return None; }
            provider
        }
    };
    let generator = AnisetteDataGenerator::new(Arc::new(tokio::sync::RwLock::new(provider)));
    let info = generator.get_client_info().await.ok()?;
    let client = Arc::new(GrandSlam::new(info, false, None).await.ok()?);
    Some(DeveloperSession::new(AppToken { token: saved.token, duration: saved.duration, expiry: saved.expiry }, saved.adsid, client, generator))
}

async fn saved_developer_session(dir: &Path, apple_id: &str) -> Option<DeveloperSession> {
    let mut session = restore_developer_session(dir, apple_id, CachedSessionUse::Renewal).await?;
    // A revoked server session must not be mistaken for a valid cached login.
    session.list_teams().await.ok()?;
    Some(session)
}

/// Data e ora in UTC come le scrive `NSISO8601DateFormatter` (es. `2026-09-21T19:00:00Z`).
pub fn iso8601_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    // Da giorni dal 1970 a data civile (algoritmo di Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::{anisette_url, iso8601_utc};

    #[test]
    fn server_anisette_proprio_dalla_variabile() {
        assert_eq!(anisette_url(None), Ok(None));
        assert_eq!(anisette_url(Some("")), Ok(None));
        assert_eq!(anisette_url(Some("   ")), Ok(None));
        assert_eq!(
            anisette_url(Some("http://192.168.1.3:6969/")),
            Ok(Some("http://192.168.1.3:6969".to_string()))
        );
        assert_eq!(
            anisette_url(Some(" https://ani.example.org ")),
            Ok(Some("https://ani.example.org".to_string()))
        );
        assert!(anisette_url(Some("ani.example.org")).is_err());
        assert!(anisette_url(Some("ftp://x")).is_err());
    }

    #[test]
    fn data_iso8601_come_la_scrive_apple() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_utc(951_782_400), "2000-02-29T00:00:00Z"); // anno bisestile
        assert_eq!(iso8601_utc(1_782_432_000 + 86_399), "2026-06-26T23:59:59Z");
    }
}

/// Come `open_session`, ma il codice 2FA lo porta la pagina web tramite `chan`.
/// Se il codice non arriva entro 5 minuti il login viene annullato.
pub async fn open_session_web(
    dir: &Path,
    apple_id: &str,
    password: &str,
    chan: Arc<TfaChannel>,
) -> Result<DeveloperSession, String> {
    let provider = anisette_provider(dir)?;

    let get_2fa_code = move |params: TwoFactorCallbackParams| {
        let chan = chan.clone();
        async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            *chan.last_error.lock().unwrap() = params.last_error.clone();
            *chan.tx.lock().unwrap() = Some(tx);
            chan.asking.store(true, Ordering::SeqCst);
            let answer = tokio::time::timeout(Duration::from_secs(300), rx).await;
            chan.asking.store(false, Ordering::SeqCst);
            chan.tx.lock().unwrap().take();
            Ok(match answer {
                Ok(Ok(TfaAnswer::Code(code))) => TwoFactorCallbackResponse::SubmitCode(code),
                Ok(Ok(TfaAnswer::Resend)) => TwoFactorCallbackResponse::ResendCode,
                _ => TwoFactorCallbackResponse::Abort,
            })
        }
    };

    let mut account = AppleAccount::builder(apple_id)
        .anisette_provider(provider)
        .login(password, get_2fa_code)
        .await
        .map_err(|e| format!("login Apple ID non riuscito: {}", safe_apple_error(&e)))?;

    let session = DeveloperSession::from_account(&mut account)
        .await
        .map_err(|e| format!("sessione sviluppatore non riuscita: {}", safe_apple_error(&e)))?;
    save_developer_session(dir, apple_id, &session)?;
    Ok(session)
}

/// Login e sessione verso i servizi sviluppatori di Apple.
pub async fn open_session(
    dir: &Path,
    apple_id: &str,
    password: &str,
) -> Result<DeveloperSession, String> {
    if let Some(session) = saved_developer_session(dir, apple_id).await {
        return Ok(session);
    }
    let provider = anisette_provider(dir)?;

    let get_2fa_code = async |params: TwoFactorCallbackParams| {
        if !INTERACTIVE.load(Ordering::SeqCst) {
            // Senza terminale non si può chiedere il codice: il login fallirà.
            return Ok(TwoFactorCallbackResponse::Abort);
        }
        if params.unknown {
            println!("L'ultimo metodo 2FA non ha funzionato, prova un altro.");
        } else {
            println!(
                "Inserisci il codice a 6 cifre inviato a {}:",
                if params.sms {
                    params
                        .numbers
                        .iter()
                        .find(|n| Some(n.id) == params.selected_number_id)
                        .map(|n| n.number_with_dial_code.clone())
                        .unwrap_or_else(|| "il tuo telefono".to_string())
                } else {
                    "i tuoi dispositivi".to_string()
                }
            );
        }
        println!("(d = invia ai dispositivi, r = reinvia, p<id> = SMS al numero <id>)");
        for n in params
            .numbers
            .iter()
            .filter(|n| Some(n.id) != params.selected_number_id)
        {
            println!("  ID {}: {}", n.id, n.number_with_dial_code);
        }

        let mut code = String::new();
        let _ = std::io::stdin().read_line(&mut code);
        let code = code.trim();

        if let Some(id) = code.strip_prefix('p').and_then(|s| s.parse::<u32>().ok()) {
            return Ok(TwoFactorCallbackResponse::SendSms(id));
        }
        if code == "d" {
            return Ok(TwoFactorCallbackResponse::SendToDevices);
        }
        if code == "r" && !params.unknown {
            return Ok(TwoFactorCallbackResponse::ResendCode);
        }
        Ok(TwoFactorCallbackResponse::SubmitCode(code.to_string()))
    };

    let mut account = AppleAccount::builder(apple_id)
        .anisette_provider(provider)
        .login(password, get_2fa_code)
        .await
        .map_err(|e| format!("login Apple ID non riuscito: {}", safe_apple_error(&e)))?;

    let session = DeveloperSession::from_account(&mut account)
        .await
        .map_err(|e| format!("sessione sviluppatore non riuscita: {}", safe_apple_error(&e)))?;
    save_developer_session(dir, apple_id, &session)?;
    Ok(session)
}

#[cfg(test)]
mod session_persistence_tests {
    use super::*;
    fn saved(expiry: u64) -> SavedDeveloperSession {
        SavedDeveloperSession { apple_id: "test@example.invalid".into(), machine: vec![7;16], provider_url: Some("http://127.0.0.1:8791".into()), token: "fixture".into(), adsid: "fixture".into(), duration: 300, expiry }
    }
    #[test]
    fn accepts_valid_apple_expiry_seconds_and_milliseconds() {
        for expiry in [2_000_000_000,2_000_000_000_000] {
            let s=saved(expiry);assert!(session_usable(&s,"TEST@example.invalid",&[7;16],&s.provider_url,1_900_000_000));
        }
    }
    #[test]
    fn rejects_expired_or_nearly_expired_sessions() {
        for expiry in [1_899_999_999,1_900_000_060,1_899_999_999_000] {
            let s=saved(expiry);assert!(!session_usable(&s,&s.apple_id,&s.machine,&s.provider_url,1_900_000_000));
        }
    }
    #[test]
    fn binds_session_to_account_machine_and_provider() {
        let s=saved(2_000_000_000);
        assert!(!session_usable(&s,"other@example.invalid",&s.machine,&s.provider_url,1_900_000_000));
        assert!(!session_usable(&s,&s.apple_id,&[8;16],&s.provider_url,1_900_000_000));
        assert!(!session_usable(&s,&s.apple_id,&s.machine,&Some("https://remote.invalid".into()),1_900_000_000));
    }

    #[test]
    fn quota_requires_a_provisioned_identity_and_a_reported_nonnegative_count() {
        use isideload::anisette::AnisetteProvider;
        // The CLI selects this provider at startup before creating its HTTP client.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut state = plist::Dictionary::new();
        state.insert("keychain_identifier".into(), plist::Value::Data(vec![7; 16]));
        let xml = |state: &plist::Dictionary| {
            let mut out = Vec::new();
            plist::to_writer_xml(&mut out, state).unwrap();
            out
        };
        assert!(cached_anisette_provider(&xml(&state), None).is_none());
        state.insert("adi_pb".into(), plist::Value::Data(vec![1, 2, 3]));
        let provider = cached_anisette_provider(&xml(&state), None).unwrap();
        assert!(!provider.needs_provisioning().unwrap());
        state.insert("keychain_identifier".into(), plist::Value::Data(vec![7; 8]));
        assert!(cached_anisette_provider(&xml(&state), None).is_none());
        assert_eq!(available_id_count(Some(0)), Ok(0));
        assert_eq!(available_id_count(Some(4)), Ok(4));
        assert!(available_id_count(None).is_err());
        assert!(available_id_count(Some(-1)).is_err());
    }

    #[tokio::test]
    async fn quota_with_no_session_returns_without_creating_state() {
        let dir = std::env::temp_dir().join(format!("airdock-quota-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(ACCOUNT_FILE), br#"{"apple_id":"demo@example.invalid","team_id":"DEMO"}"#).unwrap();
        assert_eq!(cached_app_id_quota(&dir).await.unwrap_err(), "cached_session_unavailable");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_file(dir.join(ACCOUNT_FILE)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

/// Sceglie il team: quello indicato, l'unico disponibile, o (in interattivo) chiede.
pub async fn pick_team(
    sess: &mut DeveloperSession,
    wanted: Option<&str>,
    interactive: bool,
) -> Result<DeveloperTeam, String> {
    let teams = sess.list_teams().await.map_err(|e| safe_apple_error(&e))?;
    if teams.is_empty() {
        return Err("nessun team sviluppatore su questo Apple ID".into());
    }
    if let Some(id) = wanted {
        return teams
            .into_iter()
            .find(|t| t.team_id == id)
            .ok_or_else(|| format!("il team {id} non esiste su questo Apple ID"));
    }
    if teams.len() == 1 || !interactive {
        return Ok(teams.into_iter().next().unwrap());
    }
    println!("Team disponibili:");
    for (i, t) in teams.iter().enumerate() {
        println!(
            "  {}: {} ({})",
            i + 1,
            t.name.as_deref().unwrap_or("<senza nome>"),
            t.team_id
        );
    }
    print!("Scegli il numero: ");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    let n: usize = s.trim().parse().map_err(|_| "scelta non valida".to_string())?;
    teams
        .into_iter()
        .nth(n.wrapping_sub(1))
        .ok_or_else(|| "scelta non valida".to_string())
}

pub async fn app_ids(
    sess: &mut DeveloperSession,
    team: &DeveloperTeam,
) -> Result<Vec<AppId>, String> {
    sess.list_app_ids(team, DeveloperDeviceType::Ios)
        .await
        .map(|r| r.app_ids)
        .map_err(|e| safe_apple_error(&e))
}

fn available_id_count(quantity: Option<i64>) -> Result<u64, String> {
    quantity.and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| "app_id_quota_not_reported".to_string())
}

/// List only. Apple can omit the count; installed apps are not a substitute.
pub async fn cached_app_id_quota(dir: &Path) -> Result<u64, String> {
    #[derive(Deserialize)]
    struct AccountSelection {
        apple_id: String,
        team_id: Option<String>,
    }
    let file = std::fs::File::open(dir.join(ACCOUNT_FILE)).map_err(|_| "cached_account_unavailable")?;
    let account: AccountSelection = serde_json::from_reader(file).map_err(|_| "cached_account_unavailable")?;
    let team_id = account.team_id.as_deref().ok_or("cached_team_unavailable")?;
    let mut session = restore_developer_session(dir, &account.apple_id, CachedSessionUse::ReadOnlyQuota).await
        .ok_or("cached_session_unavailable")?;
    let teams = session.list_teams().await.map_err(|e| safe_apple_error(&e))?;
    let team = teams.into_iter().find(|team| team.team_id == team_id)
        .ok_or("cached_team_unavailable")?;
    let result = session.list_app_ids(&team, DeveloperDeviceType::Ios).await
        .map_err(|e| safe_apple_error(&e))?;
    available_id_count(result.available_quantity)
}

fn renewal_app_name(bundle: &str) -> String {
    format!("AltKeeper {bundle}").chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .take(50).collect()
}

#[cfg(test)]
mod renewal_registration_tests {
    use super::renewal_app_name;
    #[test]
    fn apple_name_allows_only_ascii_letters_digits_and_spaces() {
        assert_eq!(renewal_app_name("app.ehpanda.TEAM"), "AltKeeper app ehpanda TEAM");
        assert_eq!(renewal_app_name("app.aidoku-Aidoku_TEAM"), "AltKeeper app aidoku Aidoku TEAM");
    }
    #[test]
    fn apple_name_is_bounded_even_for_unicode_identifiers() {
        let name=renewal_app_name(&"应用.ext-TEAM".repeat(30));
        assert_eq!(name.len(),50);
        assert!(name.bytes().all(|c|c.is_ascii_alphanumeric() || c==b' '));
    }
}

/// Free-team App IDs may disappear while the installed profile is still valid.
/// Re-register exactly the installed identifier; never change it during renewal.
pub async fn register_renewal_app_id(
    sess: &mut DeveloperSession,
    team: &DeveloperTeam,
    bundle: &str,
) -> Result<AppId, String> {
    let name = renewal_app_name(bundle);
    sess.add_app_id(team, &name, bundle, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| safe_apple_error(&e))
}

/// 为指定 App ID 启用 `INCREASED_MEMORY_LIMIT`（免费/付费账号均支持，用于大型模拟器或游戏 App）。
pub async fn enable_increased_memory_limit(
    sess: &mut DeveloperSession,
    team: &DeveloperTeam,
    app: &AppId,
) -> Result<(), String> {
    sess.add_increased_memory_limit(team, app)
        .await
        .map_err(|e| safe_apple_error(&e))
}

pub async fn download_profile(
    sess: &mut DeveloperSession,
    team: &DeveloperTeam,
    app: &AppId,
) -> Result<Profile, String> {
    sess.download_team_provisioning_profile(team, app, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| safe_apple_error(&e))
}

#[cfg(test)]
mod failure_code_tests {
    use super::*;
    #[test] fn captures_signed_apple_codes_without_report_secrets() {
        assert_eq!(failure_code("Auth error -80045: token=private"),Some("-80045".into()));
        assert_eq!(failure_code("DeveloperError(9401, private)"),Some("9401".into()));
        assert_eq!(failure_code("Socket(Kind(TimedOut))"),None);
    }
}
