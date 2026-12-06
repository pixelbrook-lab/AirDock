# AirDock Setup & Local Signing Guide

[简体中文](DEPLOYMENT.md) | [English](DEPLOYMENT.en.md)

This guide walks through setting up AirDock on a brand-new x86_64 OpenWrt / iStoreOS router from scratch, choosing an Anisette backend, and—if you want a fully self-contained router—building the optional local `/opt/akadi-vm` runtime step by step.

---

## 1. Fresh Router Setup (5 Minutes)

### Step 1: Install the IPK

Download `luci-app-airdock_<version>_x86_64.ipk` from [Releases](https://github.com/pixelbrook-lab/AirDock/releases), copy it to `/tmp` on your router, and install it over SSH:

```sh
opkg install /tmp/luci-app-airdock_0.4.0-1_x86_64.ipk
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

Verify that your x86_64 router exposes KVM:

```sh
ls -l /dev/kvm
```

If `/dev/kvm` is missing, use **Option 2 (Docker)** instead.

### Target Layout of `/opt/akadi-vm`

AirDock expects this directory layout (configurable via `option adi_runtime` in `/etc/config/airdock`):

```text
/opt/akadi-vm/
├── runtime-manifest.json          # Declares the base qcow2 filename and expected SHA-256
├── vmlinuz                        # x86_64 Linux kernel with virtio-blk and virtio-console
├── initramfs                      # Boots, mounts /dev/vda, and runs the serial handler loop
├── base-<64-hex-sha256>.qcow2     # Read-only base disk (minimal Linux + Wine + Apple DLLs + helper)
├── apple-root.cer                 # Apple Root CA certificate (DER or PEM)
└── qemu/
    └── usr/
        ├── bin/
        │   ├── qemu-system-x86_64
        │   └── qemu-img
        ├── lib/                   # Shared libraries needed by QEMU (loaded via LD_LIBRARY_PATH)
        └── share/qemu/            # QEMU firmware blobs (BIOS, kvmvapic.bin, etc.)
```

### Step-by-Step Build Instructions

Build the runtime on a regular x86_64 Linux machine or VM, then copy `/opt/akadi-vm` to your router.

#### Step 1: Prepare Portable QEMU (`qemu/`)

OpenWrt firmware usually does not include a full x86_64 QEMU package, so AirDock invokes binaries from `/opt/akadi-vm/qemu/usr/bin/`.
1. Install `qemu-system-x86` and `qemu-utils` on a compatible x86_64 Linux environment.
2. Copy `qemu-system-x86_64` and `qemu-img` into `qemu/usr/bin/`, and copy `/usr/share/qemu/*` into `qemu/usr/share/qemu/`.
3. Run `ldd` on both binaries and copy their required `.so` dependencies into `qemu/usr/lib/` (if you use statically linked QEMU binaries, leave `qemu/usr/lib/` empty).

#### Step 2: Create the Base Disk Image (`base.qcow2`)

1. Create a sparse disk image:
   ```sh
   qemu-img create -f qcow2 base.qcow2 512M
   ```
2. Install a minimal Linux root filesystem (Alpine or stripped Debian) plus `wine` inside the image.
3. Download the official **Windows iTunes / iCloud installer** from Apple, extract the Apple Application Support DLLs (`CoreADI.dll`, `CoreFoundation.dll`, etc.), and place them in your Wine prefix.
4. Add a small helper binary/script inside the image that invokes the ADI provisioning, resync, and OTP routines and stores machine state persistently on the mounted disk.

#### Step 3: Build `vmlinuz` and the `initramfs` Serial Loop

AirDock launches QEMU with these fixed virtual devices (see [src/adi_local.rs](../src/adi_local.rs)):
- Disk: `-drive file=<machine.qcow2>,if=virtio,format=qcow2` (appears as `/dev/vda`)
- Serial channel: `-device virtserialport,bus=virtio-serial0.0,chardev=adi,name=org.altkeeper.adi,nr=1` (appears as `/dev/virtio-ports/org.altkeeper.adi`)
- Machine UUID: `-uuid <device_uuid>`
- Network: `-nic none`

Your kernel needs `VIRTIO_PCI`, `VIRTIO_BLK`, `VIRTIO_CONSOLE`, and `HW_RANDOM_VIRTIO`. Your `initramfs` `/init` script should:
1. Mount `/proc`, `/sys`, `/dev`, and `/dev/vda` (read-write).
2. Open `/dev/virtio-ports/org.altkeeper.adi` and emit a single line: `READY`.
3. Loop line-by-line on incoming commands and reply using this plain-text protocol (all binary blobs use single-line standard Base64):

| Host Command | Meaning | Expected Guest Reply |
|---|---|---|
| `O` | Request current OTP headers | `O  ` (empty fields) if not yet provisioned, or `O <mid_b64> <otp_b64>` |
| `S <spim>` | Start machine provisioning | `S 0 <cpim_b64>` on success, or `S <nonzero_code>` |
| `E <ptm> <tk>` | Finish provisioning and persist state to disk | `E 0` on success, or `E <nonzero_code>` |
| `R <sim>` | Resync machine state with Apple | `R 0 <md_m_b64> <srm_b64>` on success, or `R <nonzero_code>` |
| `Q` | Idle timeout (30 s) or daemon shutdown | Run `sync` and `poweroff -f` immediately |

#### Step 4: Hash the Base Disk and Write `runtime-manifest.json`

Once the base disk is shut down cleanly:

```sh
SHA=$(sha256sum base.qcow2 | awk '{print $1}')
mv base.qcow2 "base-${SHA}.qcow2"
cat > runtime-manifest.json <<EOF
{
  "schema": 1,
  "provider": "local-windows-adi",
  "golden_filename": "base-${SHA}.qcow2",
  "golden_sha256": "${SHA}",
  "public_runtime_only": true,
  "guest_memory_mib": 256,
  "requires_kvm": true
}
EOF
```

#### Step 5: Add `apple-root.cer`

Download **Apple Root CA** from [Apple PKI](https://www.apple.com/certificateauthority/) (DER or PEM) and save it as `/opt/akadi-vm/apple-root.cer`.

#### Step 6: Copy to the Router and Verify

Copy the completed directory to `/opt/akadi-vm/` on your router and restart AirDock:

```sh
/etc/init.d/airdock restart
logread | grep -i airdock | tail -n 5
wget -qO- http://127.0.0.1:8791/health
```

You should see `local-adi: true` in the log and `{"provider":"local-windows-adi","ready":true}` from `127.0.0.1:8791/health`. Seeing no QEMU process in `ps` while idle is expected—it starts on demand and shuts down 30 seconds after finishing.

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
