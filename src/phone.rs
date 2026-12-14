//! Collegamento in Wi-Fi all'iPhone: pairing remoto (RPPairing), tunnel
//! TLS-PSK, RSD e client misagent per i profili di provisioning.

use std::any::Any;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use idevice::{
    IdeviceService, ReadWrite, RsdService,
    misagent::MisagentClient,
    remote_pairing::{
        RemotePairingClient, RemotePairingLockdownService, RpPairingFile, RpPairingSocket,
        tunnel::connect_tls_psk_tunnel_native,
    },
    rsd::RsdHandshake,
    tcp::adapter::Adapter,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection},
};
use tokio::net::TcpStream;

pub const HOST_NAME: &str = "casa2";

pub fn dbg<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

/// Il client misagent, più il tunnel (`adapter`) e la stretta di mano RSD (`hs`) con cui aprire
/// gli altri servizi del telefono (installazione e rimozione di app), più gli oggetti che devono
/// restare vivi finché serve.
pub struct PhoneLink {
    pub misagent: MisagentClient,
    pub adapter: idevice::tcp::handle::AdapterHandle,
    pub hs: RsdHandshake,
    _keep: Vec<Box<dyn Any + Send>>,
}

/// Entitlements are used in memory to check the scope of profile-only recovery.
/// Do not persist the device's list of unrelated software.
pub async fn installed_apps(
    link: &mut PhoneLink,
) -> Result<std::collections::HashMap<String, plist::Value>, String> {
    use idevice::installation_proxy::InstallationProxyClient;
    let mut client = InstallationProxyClient::connect_rsd(&mut link.adapter, &mut link.hs)
        .await
        .map_err(dbg)?;
    let options: plist::Value = plist::from_bytes(br#"<plist version="1.0"><dict><key>ApplicationType</key><string>User</string><key>ReturnAttributes</key><array><string>CFBundleIdentifier</string><string>CFBundleShortVersionString</string><string>CFBundleVersion</string><string>Entitlements</string><string>TeamIdentifier</string><string>ProfileValidated</string></array></dict></plist>"#).map_err(dbg)?;
    let mut result = std::collections::HashMap::new();
    for app in client.browse(Some(options)).await.map_err(dbg)? {
        if let Some(id) = app
            .as_dictionary()
            .and_then(|d| d.get("CFBundleIdentifier"))
            .and_then(|v| v.as_string())
        {
            result.insert(id.to_owned(), app);
        }
    }
    Ok(result)
}

/// Query the installation database, not leftover provisioning profiles.
pub async fn installed_bundle_ids(link: &mut PhoneLink) -> Result<std::collections::HashSet<String>, String> {
    use idevice::installation_proxy::InstallationProxyClient;
    let mut client=InstallationProxyClient::connect_rsd(&mut link.adapter,&mut link.hs).await.map_err(dbg)?;
    let options:plist::Value=plist::from_bytes(br#"<plist version="1.0"><dict><key>ApplicationType</key><string>User</string><key>ReturnAttributes</key><array><string>CFBundleIdentifier</string></array></dict></plist>"#).map_err(dbg)?;
    let mut ids=std::collections::HashSet::new();
    for app in client.browse(Some(options)).await.map_err(dbg)? {
        if let Some(id)=app.as_dictionary().and_then(|d|d.get("CFBundleIdentifier")).and_then(|v|v.as_string()) {
            ids.insert(id.to_string());
        }
    }
    Ok(ids)
}

/// Aspetta il PIN mostrato sull'iPhone in `pin.txt` (max 2 minuti).
async fn ask_pin() -> String {
    println!("   l'iPhone chiede un PIN: scrivilo in pin.txt (attendo 2 minuti)");
    for _ in 0..120 {
        if let Ok(s) = tokio::fs::read_to_string("pin.txt").await {
            let pin = s.trim().to_string();
            if !pin.is_empty() {
                let _ = tokio::fs::remove_file("pin.txt").await;
                return pin;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    String::new()
}

/// 线程安全的单次设备连接参数（进程内调度严禁通过环境变量传参）。
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    pub pairing_file: Option<String>,
    pub expected_udid: Option<String>,
    pub strict_target: bool,
}

impl ConnectOptions {
    pub fn from_env() -> Self {
        Self {
            pairing_file: crate::env::var("PAIRING_FILE"),
            expected_udid: crate::env::var("EXPECTED_UDID"),
            strict_target: crate::env::var("STRICT_TARGET").as_deref() == Some("1"),
        }
    }
}

/// 通过显式 `ConnectOptions` 连接指定 iOS 设备（线程安全，供单二进制进程内调度使用）。
pub async fn connect_with(
    addr: SocketAddr,
    default_pairing: &str,
    opts: &ConnectOptions,
) -> Result<PhoneLink, String> {
    let pairing_path = opts.pairing_file.as_deref().unwrap_or(default_pairing);
    if !Path::new(pairing_path).exists() {
        return Err(format!(
            "missing remote pairing file {pairing_path}: create it with `airdock pair-usb`"
        ));
    }
    let mut pf = RpPairingFile::read_from_file(pairing_path)
        .await
        .map_err(dbg)?;

    let tcp = TcpStream::connect(addr).await.map_err(dbg)?;
    let _ = tcp.set_nodelay(true);
    let mut client = RemotePairingClient::new(RpPairingSocket::new(tcp), HOST_NAME);
    client
        .connect(&mut pf, || async { ask_pin().await })
        .await
        .map_err(|e| {
            format!(
                "device pairing failed ({e:?}). If the device no longer recognizes this pairing, recreate it with `airdock pair-usb`"
            )
        })?;

    let port = client.create_tcp_listener().await.map_err(dbg)?;
    let key = client.encryption_key().to_vec();

    let stream = TcpStream::connect(SocketAddr::new(addr.ip(), port))
        .await
        .map_err(dbg)?;
    // 禁用外层 Nagle 算法，避免 40–200ms 延迟 ACK 撞上内层 jktcp 200ms 初始 RTO
    let _ = stream.set_nodelay(true);
    let tunnel = connect_tls_psk_tunnel_native(stream, &key)
        .await
        .map_err(dbg)?;
    let info = tunnel.info.clone();

    let our_ip: IpAddr = info.client_address.parse().map_err(dbg)?;
    let their_ip: IpAddr = info.server_address.parse().map_err(dbg)?;
    let inner: Box<dyn ReadWrite> = Box::new(tunnel.into_inner());
    let mut adapter = Adapter::new(Box::new(inner), our_ip, their_ip);
    // 限制单分段 MSS ≤ 4096 且内层发送窗口为 256 KiB，配合 TCP_NODELAY 与 vendor/jktcp Partial ACK 修复
    let safe_mss = (info.mtu as usize).saturating_sub(60).clamp(1220, 4096);
    adapter.set_mss(safe_mss);
    adapter.set_send_window(256 * 1024);
    tracing::info!(
        "remote tunnel ready: addr={} mtu={} mss={} send_window=262144",
        addr,
        info.mtu,
        safe_mss
    );
    let mut adapter = adapter.to_async_handle();

    let rsd_stream = adapter.connect(info.server_rsd_port).await.map_err(dbg)?;
    let mut hs = RsdHandshake::new(rsd_stream).await.map_err(dbg)?;
    if let Some(expected) = opts.expected_udid.as_deref() {
        let actual = hs
            .properties
            .get("UniqueDeviceID")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        if actual != expected {
            return Err("device_identity_mismatch".into());
        }
    }
    let misagent = MisagentClient::connect_rsd(&mut adapter, &mut hs)
        .await
        .map_err(dbg)?;

    Ok(PhoneLink {
        misagent,
        adapter,
        hs,
        _keep: vec![Box::new(client)],
    })
}

/// Gli altri indirizzi della stessa rete /24 (senza il proprio, né rete né broadcast).
fn subnet_hosts(own: std::net::Ipv4Addr) -> Vec<std::net::Ipv4Addr> {
    let [a, b, c, d] = own.octets();
    (1..=254u8).filter(|h| *h != d).map(|h| std::net::Ipv4Addr::new(a, b, c, h)).collect()
}

/// Cerca il telefono senza Bonjour: prova la porta del servizio (di solito 49152) su tutta la
/// rete /24 della macchina, in parallelo. Serve quando le risposte Bonjour non arrivano.
pub async fn scan_lan(port: u16) -> Vec<SocketAddr> {
    // "Collegando" un socket UDP (senza mandare niente) si legge l'indirizzo locale in uso.
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    if sock.connect("192.0.2.1:9").await.is_err() {
        return Vec::new();
    }
    let Ok(IpAddr::V4(own)) = sock.local_addr().map(|a| a.ip()) else {
        return Vec::new();
    };
    let mut set = tokio::task::JoinSet::new();
    for ip in subnet_hosts(own) {
        set.spawn(async move {
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            match tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(addr)).await {
                Ok(Ok(_)) => Some(addr),
                _ => None,
            }
        });
    }
    let mut found = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(Some(addr)) = r {
            found.push(addr);
        }
    }
    found.sort();
    found
}

/// Ultimo indirizzo con cui ci si è collegati al telefono. Si prova per primo: la ricerca via
/// Bonjour serve solo quando l'IP cambia. Su un server dove altri programmi ascoltano sulla
/// stessa porta mDNS (per esempio Home Assistant) le risposte dell'iPhone possono andare perse,
/// quindi affidarsi solo alla ricerca sarebbe intermittente.
const LAST_ADDR_FILE: &str = "state/phone-addr";

fn read_last_addr(path: &Path) -> Option<SocketAddr> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn write_last_addr(path: &Path, addr: SocketAddr) {
    if read_last_addr(path) == Some(addr) {
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, addr.to_string());
}

/// Si collega al telefono: prima all'indirizzo indicato (se c'è), poi all'ultimo che ha
/// funzionato, poi a quelli trovati via Bonjour (fino a 3 ricerche). Con più iPhone in rete
/// vale quello che riconosce il nostro pairing.
pub async fn connect_auto(
    preferred: Option<SocketAddr>,
    pairing_path: &str,
    say: impl FnMut(&str),
) -> Result<(SocketAddr, PhoneLink), String> {
    connect_auto_with(preferred, pairing_path, &ConnectOptions::from_env(), say).await
}

pub async fn connect_auto_with(
    preferred: Option<SocketAddr>,
    default_pairing: &str,
    opts: &ConnectOptions,
    mut say: impl FnMut(&str),
) -> Result<(SocketAddr, PhoneLink), String> {
    let pairing_path = opts.pairing_file.as_deref().unwrap_or(default_pairing);
    if opts.strict_target {
        let address = preferred.ok_or("Explicit target address required")?;
        let link = connect_with(address, pairing_path, opts).await?;
        return Ok((address, link));
    }
    if !Path::new(pairing_path).exists() {
        return Err(format!(
            "missing remote pairing file {pairing_path}: create it with `airdock pair-usb`"
        ));
    }
    const PER_TRY: Duration = Duration::from_secs(12);
    let cache = Path::new(LAST_ADDR_FILE);
    let mut tried: Vec<SocketAddr> = Vec::new();
    let mut last_err = String::new();

    let mut known: Vec<SocketAddr> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("state/device-choice.json") {
        if let Ok(choice) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(address) = choice["address"].as_str().and_then(|s| s.parse::<SocketAddr>().ok()) {
                if choice["mode"].as_str() == Some("manual") {
                    let link = tokio::time::timeout(PER_TRY, connect_with(address, pairing_path, opts))
                        .await
                        .map_err(|_| "selected device timed out".to_string())??;
                    write_last_addr(cache, address);
                    return Ok((address, link));
                }
                known.push(address);
            }
        }
    }
    known.extend(preferred);
    if let Some(last) = read_last_addr(cache) {
        if !known.contains(&last) {
            known.push(last);
        }
    }
    for addr in known {
        tried.push(addr);
        match tokio::time::timeout(PER_TRY, connect_with(addr, pairing_path, opts)).await {
            Ok(Ok(link)) => {
                write_last_addr(cache, addr);
                return Ok((addr, link));
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = format!("{addr} timed out"),
        }
        say(&format!("{addr} unreachable, scanning LAN..."));
    }
    if tried.is_empty() {
        say("Scanning local network for paired device...");
    }

    let port = read_last_addr(cache).map(|a| a.port()).unwrap_or(49152);
    let mut found = scan_lan(port).await;
    found.retain(|a| !tried.contains(a));
    for addr in found {
        tried.push(addr);
        say(&format!("Found candidate device at {addr}, connecting..."));
        match tokio::time::timeout(PER_TRY, connect_with(addr, pairing_path, opts)).await {
            Ok(Ok(link)) => {
                write_last_addr(cache, addr);
                return Ok((addr, link));
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = format!("{addr} timed out"),
        }
    }

    if tried.is_empty() || last_err.is_empty() {
        Err("paired iOS device not reachable on local network".into())
    } else {
        Err(last_err)
    }
}

/// Crea il pairing remoto via USB, senza richieste sul telefono.
/// Serve un usbmuxd raggiungibile via TCP in USBMUXD_SOCKET_ADDRESS
/// (per esempio quello del Mac, inoltrato con un tunnel SSH).
pub async fn pair_usb(out: &str) -> Result<(), String> {
    let var = std::env::var("USBMUXD_SOCKET_ADDRESS")
        .map_err(|_| "manca USBMUXD_SOCKET_ADDRESS (ip:porta di un usbmuxd)".to_string())?;
    let sock: SocketAddr = var.parse().map_err(dbg)?;
    let stream = TcpStream::connect(sock).await.map_err(dbg)?;
    let mut mux = UsbmuxdConnection::new(Box::new(stream), 1);
    let devs = mux.get_devices().await.map_err(dbg)?;
    let dev = devs
        .iter()
        .find(|d| d.connection_type == Connection::Usb)
        .ok_or("nessun iPhone collegato via USB")?;
    let provider = dev.to_provider(UsbmuxdAddr::from_env_var().map_err(dbg)?, "altkeeper");

    let service = RemotePairingLockdownService::connect(&provider)
        .await
        .map_err(dbg)?;
    let mut client = service.into_client(HOST_NAME).map_err(dbg)?;
    let mut pf = RpPairingFile::generate(HOST_NAME);
    // Su un canale USB già fidato non compare nessuna richiesta: il PIN non serve.
    client
        .connect(&mut pf, || async { "000000".to_string() })
        .await
        .map_err(dbg)?;
    pf.write_to_file(out).await.map_err(dbg)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(out,std::fs::Permissions::from_mode(0o600)).map_err(dbg)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("altkeeper-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn la_rete_da_scansionare_esclude_se_stessi() {
        let hosts = subnet_hosts("192.168.1.63".parse().unwrap());
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&"192.168.1.63".parse().unwrap()));
        assert!(hosts.contains(&"192.168.1.1".parse().unwrap()));
        assert!(hosts.contains(&"192.168.1.254".parse().unwrap()));
        assert!(!hosts.contains(&"192.168.1.0".parse().unwrap()));
        assert!(!hosts.contains(&"192.168.1.255".parse().unwrap()));
        assert!(hosts.iter().all(|h| h.octets()[..3] == [192, 168, 1]));
    }

    #[test]
    fn ultimo_indirizzo_scritto_e_riletto() {
        let p = temp_file("addr/phone-addr");
        assert_eq!(read_last_addr(&p), None);
        let a: SocketAddr = "192.168.1.149:49152".parse().unwrap();
        write_last_addr(&p, a);
        assert_eq!(read_last_addr(&p), Some(a));
        let b: SocketAddr = "192.168.1.146:49152".parse().unwrap();
        write_last_addr(&p, b);
        assert_eq!(read_last_addr(&p), Some(b));
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn un_file_con_dentro_altro_non_e_un_indirizzo() {
        let p = temp_file("garbage");
        std::fs::write(&p, "non è un indirizzo\n").unwrap();
        assert_eq!(read_last_addr(&p), None);
        std::fs::write(&p, "  10.0.0.5:49152 \n").unwrap();
        assert_eq!(read_last_addr(&p), Some("10.0.0.5:49152".parse().unwrap()));
        let _ = std::fs::remove_file(&p);
    }
}
