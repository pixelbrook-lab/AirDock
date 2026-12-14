# AirDock Setup & Local Signing Guide

[简体中文](DEPLOYMENT.md) | [English](DEPLOYMENT.en.md)

This guide walks through setting up AirDock on a brand-new x86_64 OpenWrt / iStoreOS router from scratch, choosing an Anisette backend, and—if you want a fully self-contained router—building the optional local `/opt/akadi-vm` runtime step by step.

<a id="smart-jit"></a>

## Smart JIT in 0.4.5

Smart JIT is off for every app on first upgrade. In the AirDock dashboard, expand 智能 JIT under the app list, select a mode for a specific paired device and app, then save. The automatic path only works on an existing, verified app process. It never launches, terminates or restarts the app.

- **Router monitoring (路由器监测)** works with the original app icon and needs no shortcut. It checks selected bundles about every 12 seconds while waiting and every 20 seconds after a process has been handled. Checks back off when offline. Monitoring may increase battery use.
- **Shortcut trigger (iPad 触发)** uses no periodic JIT polling. Save the mode and generate automation parameters. In Shortcuts, create a personal automation for one app, choose “Is Opened” and “Run Immediately”. Add “Get Contents of URL”, use the generated URL, POST, the `X-AirDock-Auto-Token` header and a JSON string field named `bundle_id`. Copy the exact bundle ID from AirDock. Allow local network access if prompted. Never add an “Open App” step or use the manual launch endpoint in this automation.
- Both modes can use the shortcut. The callback `POST /api/jit/auto` requires a token scoped to one device and app on a trusted LAN or WireGuard connection. The token appears only once. Disabling the rule revokes it. Keep the endpoint private. HTTP 202 means queued or coalesced. A request is retained for up to 75 seconds with at most three preflight retries, plus waiting for a busy device. If offline before the request reaches the router, reopen the app when connected or use monitoring.
- A valid development profile, developer mode, pairing, developer services and the correct device image are required. The UI distinguishes a confirmed handshake, a classic attach and detach, and an uncertain result. An uncertain attempt is never repeated automatically on the same running PID. Apps requiring JIT before startup may still need the original one-tap launcher.
- The upload form has an optional, unchecked monitor setting. It applies only after the installation and version checks succeed. Keep the private settings file `manager/auto-jit.json` in your active data directory when upgrading.

<a id="upgrade-044"></a>

## Upgrading an existing router to 0.4.4

1. Let running tasks finish. Keep the existing IPK. Back up UCI, pairing, account, signing material and the actual data directory. Preserve the backing image and overlay paths for local ADI. Keep these backups private.
2. Check the package against SHA256SUMS before using the install command below. The service restarts briefly. If opkg keeps your configuration and writes an `-opkg` template, compare them before making changes.
3. Check `airdock version` and the app list. Keep `/opt/altkeeper/data` for migrated installations. The persistent inventory lives under `manager/managed-apps.json` in the active data directory. It survives history cleanup. Initial import requires verified installation receipts or existing signatures observed on the device.
4. For an installed app with a missing profile, use its individual repair button. This contacts Apple and may re-register the original App ID. It uses an existing certificate and checks the installed identity, version and entitlements before writing. An unsupported extension may require the original package. Check the expiry dates and reopen the app to confirm your data.

### Interpreting results

- The manual due action selects apps expiring within 72 hours. The all-apps action renews verifiable apps. Missing profiles require an explicit repair. Each host and its extensions are checked together.
- The scheduler uses each app's dates. Network events and signature deadlines trigger checks. After failed connectivity checks, the fallback interval is about 2 hours, 30 minutes or 10 minutes depending on urgency. Account and device cooldowns still apply.
- The dashboard shows 30 recent checks from a bounded log of up to 14 days and 336 entries per device. Similar observations are coalesced. Connection status becomes uncertain after 5 minutes.
- Interrupted uploads can resume on the same page for 10 minutes from the last write. Closing the page or restarting the service requires a new upload.
- To roll back, pause automatic jobs, keep the latest pairing and signing state, and use the previous package with its matching private backup. Restoring expired profiles cannot extend their lifetime.

---

## 1. Fresh Router Setup (5 Minutes)

### Step 1: Install the IPK

Download `luci-app-airdock_<version>_x86_64.ipk` from [Releases](https://github.com/pixelbrook-lab/AirDock/releases), copy it to `/tmp` on your router, and install it over SSH:

```sh
opkg install /tmp/luci-app-airdock_0.4.5-1_x86_64.ipk
```

The post-install script handles three things for you:
1. Generates a random admin PIN in `/etc/airdock/credentials.json` (`0600`). By default AirDock binds only to `127.0.0.1:8787`, so it is reachable exclusively through your authenticated LuCI session.
2. Appends a `/airdock-stream` same-origin upload prefix to `/etc/config/uhttpd` without touching your existing routes.
3. Enables the single `procd` daemon and clears the LuCI cache.

### Step 2: Pair Using Your Regular Computer's USB (No Need to Plug Into the Router)

iOS requires one wired trust handshake before it accepts wireless connections, **but you do not need to plug your device into the router's USB port** (most routers do not ship with `usbmuxd` anyway). Plug your device into your everyday computer and forward its USB mux socket to the router over SSH for a few seconds:

1. Connect your iPhone or iPad to your computer, unlock it, and tap **Trust** (on Windows, make sure iTunes or Apple Devices is installed; macOS works out of the box).
2. From your computer's terminal, open an SSH session to the router with reverse port forwarding:

```sh
# Windows (Apple Mobile Device Service listens on 127.0.0.1:27015):
ssh -R 27015:127.0.0.1:27015 root@<router-ip>

# macOS (forward the built-in usbmuxd socket):
ssh -R 27015:/var/run/usbmuxd root@<router-ip>

# Linux (with usbmuxd running):
ssh -R 27015:/var/run/usbmuxd root@<router-ip>
```

3. Inside that router SSH session, run:

```sh
mkdir -p /opt/airdock/data
chmod 700 /opt/airdock/data
cd /opt/airdock/data
USBMUXD_SOCKET_ADDRESS=127.0.0.1:27015 airdock pair-usb
```

Once `rp-pairing.plist` is created in `/opt/airdock/data/`, unplug the cable and close SSH. Everything after this runs wirelessly over Wi-Fi or WireGuard.

> Make sure **Settings → Privacy & Security → Developer Mode** is turned on on your iOS device.

### Step 3: Sign In via LuCI

Reload LuCI and open **Services → AirDock**:
1. Sign in with your Apple ID and check "Save password" so automatic background renewals can run.
2. Enter the 6-digit 2FA code from your Apple device.
3. Once your device appears online, drop any `.ipa` file onto the upload box to sign and install it wirelessly.

---

## 2. Understanding Anisette and Picking a Backend

When signing in or requesting provisioning profiles, Apple's servers expect a few device-attestation headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`, etc.) to verify that the request looks like a genuine Apple/iTunes client. The small helper that generates these headers is commonly called **Anisette**.

AirDock supports three ways to provide it:

| Option | Setup Effort | Relies on External Public Servers? | Best For |
|---|---|---|---|
| **Option 1: Default public server** | None | Yes (can be rate-limited or down) | Trying AirDock quickly |
| **Option 2: Self-hosted Docker `anisette-v3-server`** | Very easy (1 command) | **No** | **Recommended for most users** |
| **Option 3: Local KVM runtime (`/opt/akadi-vm`)** | Advanced (DIY Linux VM) | **No (single-box router setup)** | Users without a NAS who have `/dev/kvm` on the router |

### Option 1: Default Public Server

No extra configuration needed. If you run into Apple `503` errors or timeouts later, switch to Option 2 or Option 3.

### Option 2: Self-Hosted Docker `anisette-v3-server` (Recommended)

Run the open-source container on a home NAS or on the router's own Docker engine:

```sh
docker run -d --name anisette-v3 --restart unless-stopped \
  -p 6969:6969 \
  -v /opt/anisette-v3:/home/Alcoholic/.config/anisette-v3 \
  dadoum/anisette-v3-server
```

> If Docker runs on the router itself, bind `-p 127.0.0.1:6969:6969` so the port stays private.

Then point AirDock at it by adding one line in `/etc/init.d/airdock` inside `start_service()` (right after `procd_open_instance daemon`):

```sh
procd_append_param env AIRDOCK_ANISETTE_URL="http://192.168.1.10:6969"
```

Restart the service with `/etc/init.d/airdock restart`.

---

## 3. Advanced: Understanding and Building `/opt/akadi-vm` Yourself

If you want everything on the router with zero external dependencies, AirDock already includes the host-side controller in [src/adi_local.rs](../src/adi_local.rs). **This repository does not ship the VM image itself**, because it depends on proprietary Apple Windows DLLs, a Linux kernel, and QEMU binaries that cannot be distributed in an MIT repo.

Here is how it works and how you can put one together yourself.

### How It Works in Plain English

1. **Why a tiny VM?**  
   The code that generates valid attestation headers lives inside Apple's Windows DLLs (such as `CoreADI.dll`). An OpenWrt/musl router cannot execute Windows DLLs natively.
2. **What runs inside the VM?**  
   A stripped-down x86_64 Linux guest with **1 vCPU, 256 MB RAM, and no network card (`-nic none`)**. Inside, Wine runs a small helper against those DLLs—basically acting as an offline calculator.
3. **Why is it light and safe?**  
   - **It stays off when idle.** AirDock boots it only when signing in, installing, or renewing, and sends `Q` to power it off after **30 seconds** of inactivity.
   - **Your Apple password never enters the VM.** The guest has no network access and speaks only short text lines over a single `virtio-serial` pipe (`org.altkeeper.adi`). All HTTPS calls to `gsa.apple.com` are performed by AirDock on the host after verifying Apple's root certificate.
4. **Is it tied to one Apple ID or one router?**  
   No. `/opt/akadi-vm` is a **stateless, read-only base**. On any fresh router, AirDock sees no local state under `<data_dir>/native-adi/`, generates a brand-new random machine identity (`identity.json`), and creates a fresh copy-on-write overlay (`machine.qcow2`). Different routers and Apple IDs stay completely separate.

### Prerequisite Check

SSH into your x86_64 router and check KVM support and free storage:

```sh
ls -l /dev/kvm
df -h /opt
```

1. `/dev/kvm` must exist. If it is missing, use **Option 2 (Docker)** instead.
2. Keep at least **2 GB** free under `/opt` (the read-only `/opt/akadi-vm` bundle is ~335 MB, and the first-run copy-on-write disk `machine.qcow2` under `/opt/airdock/data/native-adi/` uses ~1 GB).

### Copy-Paste SSH Commands to Build `/opt/akadi-vm`

This repository ships an automated open-source builder under [tools/adi-vm-builder/](../tools/adi-vm-builder/) (C helper source, Wine registry template, portable OpenWrt QEMU fetcher, and shell builder). Run the commands below on **any x86_64 Linux machine with Docker** (a home NAS, a Linux PC, or the router itself if it runs Docker).

#### Step 1: Clone the Builder and Generate `akadi-vm` (~5–10 Minutes)

SSH into your Docker host and run:

```sh
# 1. Clone the open-source builder scripts
mkdir -p ~/airdock-vm-work && cd ~/airdock-vm-work
git clone --depth 1 https://github.com/pixelbrook-lab/AirDock.git
mkdir -p out cache

# 2. Build inside a disposable Debian container (leaves your host untouched)
docker run --rm \
  -v "$PWD/AirDock:/repo:ro" \
  -v "$PWD/out:/out" \
  -v "$PWD/cache:/cache" \
  -e CACHE_DIR=/cache \
  debian:bookworm-slim \
  bash /repo/tools/adi-vm-builder/build-akadi-vm.sh /out/akadi-vm
```

> **Tips**:
> - If a download drops midway, just re-run the exact same `docker run` command—downloaded files in `./cache` are reused automatically.
> - If you already have Apple's official Windows `iCloudSetup.exe` (v7.21.0.23), drop it into `./cache/iCloudSetup.exe` to skip downloading it again.
> - On a native Debian 12 box without Docker, run `sudo CACHE_DIR="$PWD/cache" bash AirDock/tools/adi-vm-builder/build-akadi-vm.sh "$PWD/out/akadi-vm"`.

The script compiles the 32-bit helper, extracts Apple's components from the official installer, strips debug symbols from Wine to keep size down, packs an Alpine `linux-virt` kernel + `initramfs`, compresses `base-<SHA256>.qcow2`, fetches portable OpenWrt x86_64 musl QEMU binaries, and writes `runtime-manifest.json`. The finished folder is ~334 MB.

#### Step 2: Copy `akadi-vm` to Your Router

Replace `<router-ip>` with your router's IP address (for example `192.168.1.1`):

```sh
# If built on a NAS or another Linux machine:
scp -r ~/airdock-vm-work/out/akadi-vm root@<router-ip>:/opt/akadi-vm

# If built directly on the router via Docker:
# mv ~/airdock-vm-work/out/akadi-vm /opt/akadi-vm
```

#### Step 3: Restart AirDock and Verify

SSH into your router and run:

```sh
chmod -R a+rX /opt/akadi-vm
/etc/init.d/airdock restart
logread | grep -i airdock | tail -n 5
wget -qO- http://127.0.0.1:8791/health; echo ""
```

Check for two things:
1. `logread` prints **`local-adi: true`**.
2. `wget` returns **`{"provider":"local-windows-adi","ready":true}`**.

You are done. On the **very first sign-in**, the guest VM takes ~40 seconds to initialize its Wine prefix and provision a fresh random machine identity with Apple. Every subsequent wake-up takes **1–2 seconds**, and the VM powers off automatically after 30 seconds of idle time—so seeing no QEMU process in `ps` while idle is expected. You can safely delete `~/airdock-vm-work` on your build machine afterward.

### Reference: Directory Layout & Serial Protocol

For anyone inspecting or customizing the runtime:

```text
/opt/akadi-vm/
├── runtime-manifest.json          # Declares the base qcow2 filename and expected SHA-256
├── vmlinuz                        # Alpine x86_64 linux-virt kernel
├── initramfs                      # Mounts /dev/vda and hands off to /init via switch_root
├── base-<64-hex-sha256>.qcow2     # Read-only base disk (BusyBox + Wine wow64 + Apple DLLs + helper)
├── apple-root.cer                 # Apple Root CA certificate (DER)
└── qemu/
    └── usr/
        ├── bin/
        │   ├── qemu-system-x86_64 # Portable OpenWrt musl QEMU binary
        │   └── qemu-img           # Copy-on-write overlay tool
        ├── lib/                   # Shared musl libraries loaded via LD_LIBRARY_PATH
        └── share/qemu/            # QEMU SeaBIOS firmware blobs
```

AirDock starts QEMU with `-drive file=<machine.qcow2>,if=virtio,format=qcow2`, `-nic none`, and a single `virtio-serial` channel named `org.altkeeper.adi` (`/dev/vport0p1` inside the guest). Host and guest exchange tab-delimited plain-text lines (binary payloads encoded as single-line standard Base64):

| Host Command | Meaning | Expected Guest Reply |
|---|---|---|
| `O` | Request current OTP headers | `O\t\t` if unprovisioned, or `O\t<mid_b64>\t<otp_b64>` |
| `S <spim>` | Start machine provisioning | `S\t0\t<cpim_b64>` on success, or `S\t<nonzero_code>\t` |
| `E <ptm> <tk>` | Finish provisioning and save state to disk | `E\t0` on success, or `E\t<nonzero_code>` |
| `R <sim>` | Resync machine state with Apple | `R\t0\t<md_m_b64>\t<srm_b64>` on success, or `R\t<nonzero_code>\t\t` |
| `Q` | Idle timeout (30 s) or daemon shutdown | Stop Wine, run `sync`, and `poweroff -f` immediately |

### Reusing on Another Router (Privacy Boundary)

- **Safe to reuse**: `/opt/akadi-vm/` contains no account credentials or machine identity. Copy it to another KVM-capable router and AirDock will automatically mint a fresh `identity.json` and `machine.qcow2`.
- **Never copy to someone else**: `/opt/airdock/data/` (or legacy `/opt/altkeeper/data/`) and `/etc/airdock/credentials.json`. Those hold your Apple account, signing keys, device pairing, and machine state.

---

## 4. One-Tap JIT from an iPad Home Screen Shortcut

1. Bind AirDock to your router's LAN IP (for example `192.168.1.1`) so your iPad can reach port `8787` directly:
   ```sh
   uci set airdock.main.bind='192.168.1.1'
   uci commit airdock
   /etc/init.d/airdock restart
   ```
2. In LuCI **Services → AirDock**, expand **Remote JIT & iPad Shortcuts** and click **Generate / Rotate Shortcut Token**. Copy the token shown once.
3. In Apple **Shortcuts** on your iPad, create a shortcut with one **Get Contents of URL** action:
   - URL: `http://192.168.1.1:8787/api/jit/launch`
   - Method: `POST`
   - Headers: `X-Jit-Token: <your-token>` and `Content-Type: application/json`
   - Request Body (`JSON`): `bundle_id` = your app's bundle ID (shown in AirDock's app list).
4. Add the shortcut to your Home Screen.

> Requests authenticated with `X-Jit-Token` are accepted only from private LAN and WireGuard IP ranges; public IPs are rejected.

---

## 5. Configuration Reference

UCI config file (`/etc/config/airdock`):

```text
config main 'main'
	option enabled '1'
	option bind '127.0.0.1'
	option port '8787'
	option phone ''
	option data_dir '/opt/airdock/data'
	option adi_runtime '/opt/akadi-vm'
```

Useful environment variables:
- `AIRDOCK_ANISETTE_URL`: Custom URL for a self-hosted `anisette-v3-server`.
- `AIRDOCK_DDI_DIR`: Custom cache directory for Developer Disk Images (default: `<data_dir>/ddi`).
- `AIRDOCK_DDI_BASE_URL`: Custom base URL for fetching Cryptex DDI assets (default: `doronz88/DeveloperDiskImage`).
