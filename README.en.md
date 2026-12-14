# AirDock

[简体中文](README.md) | [English](README.en.md)

AirDock is a small, single-binary daemon for x86_64 OpenWrt / iStoreOS routers. It sideloads IPA files to your iPhone or iPad over Wi-Fi or WireGuard, renews free 7-day apps in the background before they expire, and enables JIT remotely for emulators and other JIT apps.

Your PC or Mac does not need to stay on. Once paired, the router handles renewals automatically whenever your device is on your home Wi-Fi or WireGuard VPN.

## Smart JIT in 0.4.5

Off by default. Choose router monitoring or a Shortcuts “App Is Opened” trigger for each managed app. Smart JIT checks the existing process and never force-restarts an app. For software requiring activation before launch, keep using the manual shortcut. See [setup and compatibility](docs/DEPLOYMENT.en.md#smart-jit).

## Upgrading to 0.4.4

Check the managed app list in LuCI after upgrading. A missing provisioning profile stays visible if the installation was previously verified. Use the affected app's repair button to request its missing profile. The operation checks the device, team, installed version, existing certificate and required entitlements. It preserves installed apps and other profiles.

Keep the original data directory during migration. Back up configuration, pairing and signing material and let active jobs finish. Keep installation history until the first inventory check completes. See [upgrade and recovery](docs/DEPLOYMENT.en.md#upgrade-044).

## What It Does

- **Hands-off 7-day renewal**: Watches for your paired iPhone or iPad to appear on LAN or WireGuard and refreshes expiring provisioning profiles before they lapse, while backing up and cleaning superseded profiles.
- A single static Linux executable runs on the router without Python or extra shared libraries. Memory use varies with devices and workload.
- **Handles 1–2 GB IPAs**: Streams 4 MB raw binary chunks through `uhttpd`'s same-origin proxy (`proxy_prefix`) straight to disk instead of buffering Base64 in memory. Automatically checks whether an app declares `com.apple.developer.kernel.increased-memory-limit` and enables that capability on free Apple accounts too.
- **Remote JIT without burning an app slot**: Works on iOS / iPadOS 17 through 27, including iOS 26.4+ / 27 Cryptex DDI mounting and TXM `brk #0xf00d` region preparation. Detaches cleanly as soon as JIT is ready—no local loopback VPN or extra debugger app needed on the iPad.
- **Flexible Anisette backends**: Works out of the box with a public Anisette v3 server, or you can point it to your own Docker `anisette-v3-server`, or build an optional local KVM runtime (`/opt/akadi-vm`) on the router itself.

## Hamster keyboard and App ID quota

Starting with 0.4.3, AirDock can associate the adapted Hamster app and its keyboard with one App Group. It checks both signatures before installation and both provisioning profiles during renewal. Both targets must declare the same `HamsterAppGroupIdentifier` in Info.plist.

Run `airdock app-id-quota` from the directory containing the AirDock account to query the remaining registrations reported by Apple using an existing session. The command reports an error if the session has expired or Apple omits the count.

## Requirements

- An x86_64 OpenWrt or iStoreOS router (4 GB+ free storage recommended if you plan to install 1–2 GB IPAs).
- An iPhone or iPad running iOS / iPadOS 17+ with Developer Mode enabled, plus a USB cable for the one-time initial pairing.

## Quick Start

For a plain-language walkthrough—including step-by-step instructions to build the optional local `/opt/akadi-vm` backend yourself—see **[Deployment & Local ADI Guide (docs/DEPLOYMENT.en.md)](docs/DEPLOYMENT.en.md)**.

### 1. Install the IPK

Download `luci-app-airdock_<version>_x86_64.ipk` from [Releases](https://github.com/pixelbrook-lab/AirDock/releases) and install it on your router:

```sh
opkg install ./luci-app-airdock_0.4.5-1_x86_64.ipk
```

On a fresh router, the post-install script generates a random PIN in `/etc/airdock/credentials.json` (`0600`, bound to `127.0.0.1` for LuCI proxy access) and adds the `/airdock-stream` streaming upload prefix to `uhttpd`.

### 2. Pair Over Your Computer's USB (No Need to Plug Into the Router)

iOS requires one wired trust handshake before wireless connections are allowed, but **you do not need to plug your device into the router itself**. Plug your iPhone or iPad into your regular computer (Windows with iTunes / Apple Devices installed, or macOS), unlock it and tap Trust, then forward your computer's `usbmuxd` socket to the router over SSH for a few seconds:

```sh
# On Windows (Apple Mobile Device Service listens on 127.0.0.1:27015):
ssh -R 27015:127.0.0.1:27015 root@<router-ip>

# On macOS (forward the built-in usbmuxd socket):
ssh -R 27015:/var/run/usbmuxd root@<router-ip>
```

Inside that router SSH session, run:

```sh
mkdir -p /opt/airdock/data && chmod 700 /opt/airdock/data
cd /opt/airdock/data
USBMUXD_SOCKET_ADDRESS=127.0.0.1:27015 airdock pair-usb
```

Once `rp-pairing.plist` is saved, unplug the cable and close SSH. Everything else runs wirelessly.

### 3. Sign In and Sideload

Open LuCI **Services → AirDock** and sign in with your Apple ID (save the password if you want background auto-renewal). You can view remaining days per app and drag-and-drop `.ipa` files to sign and install them over Wi-Fi.

### 4. Enable Remote JIT (Optional)

Expand **Remote JIT & iPad Shortcuts** on the page:
1. Click **Fetch Developer Disk Image (~17 MB)** once (or run `airdock ddi-fetch --ddi-dir /opt/airdock/data/ddi`).
2. Click **Launch JIT** next to any installed app while your device is unlocked.
3. To trigger JIT straight from an iPad home screen icon, generate a dedicated `X-Jit-Token` and add a single "Get Contents of URL" action in Apple Shortcuts. Token auth only accepts LAN and WireGuard private IPs.

## What Is Not Included

- This repository is published under the **MIT** license and contains only AirDock's source code and packaging scripts.
- No proprietary binaries (Apple DLLs, Windows components, Linux kernels, or prebuilt `/opt/akadi-vm` VM images) are bundled in this repo or its releases. If you want a fully self-contained KVM setup, this repository includes open-source builder scripts under [tools/adi-vm-builder/](tools/adi-vm-builder/)—follow the copy-paste SSH commands in [docs/DEPLOYMENT.en.md](docs/DEPLOYMENT.en.md) to build your own.

## Acknowledgements

- Early renewal design inspired by [BartolomeoRusso9/AltKeeper](https://github.com/BartolomeoRusso9/AltKeeper) (MIT).
- Signing and Apple developer APIs powered by [nab138/isideload](https://github.com/nab138/isideload) (MIT) and [isideload-apple-codesign](https://crates.io/crates/isideload-apple-codesign) (MPL-2.0).
- Wireless pairing, RSD tunnel, AFC, Misagent, DVT, Cryptex DDI, and DebugProxy built on [jkcoxson/idevice](https://github.com/jkcoxson/idevice) (MIT).
- iOS 26 / 27 TXM `brk #0xf00d` handshake implemented from scratch against the public protocol specification, without reusing AGPL code.

See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full dependency notices.
