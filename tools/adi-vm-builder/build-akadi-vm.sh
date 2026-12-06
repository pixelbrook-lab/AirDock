#!/usr/bin/env bash
# 从零构建 AirDock 本地 KVM ADI 只读底座（/opt/akadi-vm）。
# 建议在任意 x86_64 Debian 12 (bookworm) 环境或官方 debian:bookworm Docker 容器内运行。
# 本脚本只下载上游开源包与用户自行指定的苹果官方 iCloud 7.21 安装包，不含任何个人凭据。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${1:-${PWD}/akadi-vm}"
WORK_DIR="${WORK_DIR:-/tmp/akadi-build}"
CACHE_DIR="${CACHE_DIR:-${WORK_DIR}/cache}"
ICLOUD_EXE="${ICLOUD_EXE:-}"
ICLOUD_URL="${ICLOUD_URL:-https://updates.cdn-apple.com/2020/windows/001-39935-20200911-1A70AA56-F448-11EA-8CC0-99D41950005E/iCloudSetup.exe}"
ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64}"

echo "=== [1/7] 安装基础构建工具与 WineHQ Debian 源 ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl gnupg p7zip-full msitools \
  gcc-mingw-w64-i686-win32 binutils-mingw-w64-x86-64 \
  qemu-utils e2fsprogs cpio gzip xz-utils python3 dpkg

dpkg --add-architecture i386
mkdir -pm755 /etc/apt/keyrings
if [ ! -f /etc/apt/keyrings/winehq-archive.key ]; then
  curl -fsSL --retry 5 https://dl.winehq.org/wine-builds/winehq.key -o /etc/apt/keyrings/winehq-archive.key
fi
if [ ! -f /etc/apt/sources.list.d/winehq-bookworm.sources ]; then
  curl -fsSL --retry 5 https://dl.winehq.org/wine-builds/debian/dists/bookworm/winehq-bookworm.sources \
    -o /etc/apt/sources.list.d/winehq-bookworm.sources
fi
apt-get update -qq

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"/{wine-root,apple-extract,guest-root,initrd-root,alpine} "${CACHE_DIR}"/{debs,alpine} "${OUT_DIR}"

echo "=== [2/7] 编译 32 位 adi-native-session.exe ==="
i686-w64-mingw32-gcc -Os -s "${SCRIPT_DIR}/adi-native-session.c" \
  -o "${WORK_DIR}/adi-native-session.exe" -lcrypt32

echo "=== [3/7] 提取官方 Windows iCloud 7.21.0.23 组件 ==="
if [ -z "${ICLOUD_EXE}" ]; then
  ICLOUD_EXE="${CACHE_DIR}/iCloudSetup.exe"
  if [ ! -s "${ICLOUD_EXE}" ]; then
    echo "正在从苹果官方 CDN 下载 iCloudSetup.exe (约 154 MB)..."
    curl -fL --retry 5 --retry-delay 2 --progress-bar "${ICLOUD_URL}" -o "${ICLOUD_EXE}.part"
    mv "${ICLOUD_EXE}.part" "${ICLOUD_EXE}"
  else
    echo "复用已缓存的 ${ICLOUD_EXE}"
  fi
fi
7z x -y -o"${WORK_DIR}/apple-extract/stage1" "${ICLOUD_EXE}" \
  AppleApplicationSupport.msi iCloud.msi >/dev/null
msiextract -C "${WORK_DIR}/apple-extract/aas" "${WORK_DIR}/apple-extract/stage1/AppleApplicationSupport.msi" >/dev/null
msiextract -C "${WORK_DIR}/apple-extract/icloud" "${WORK_DIR}/apple-extract/stage1/iCloud.msi" >/dev/null

AAS_SRC="$(find "${WORK_DIR}/apple-extract/aas" -type d -name 'Apple Application Support' | head -n 1)"
IS_SRC="$(find "${WORK_DIR}/apple-extract/icloud" -type d -name 'Internet Services' | head -n 1)"
if [ -z "${AAS_SRC}" ] || [ -z "${IS_SRC}" ]; then
  echo "错误：未能在 iCloudSetup.exe 中找到 Apple Application Support 或 Internet Services 目录" >&2
  exit 1
fi

echo "=== [4/7] 下载并提取精简 Wine (wow64) 与 Debian 共享库 ==="
(
  cd "${CACHE_DIR}/debs"
  if [ ! -f .complete ]; then
    rm -f ./*.deb
    apt-get download \
      wine-stable wine-stable-amd64 wine-stable-i386 \
      libc6 libbrotli1 libexpat1 libfontconfig1 libfreetype6 libgcc-s1 \
      libgmp10 libgnutls30 libffi8 libidn2-0 libpng16-16 libtasn1-6 \
      libunistring2 libunwind8 libusb-1.0-0 libhogweed6 libnettle8 \
      libp11-kit0 libudev1 liblzma5 zlib1g
    touch .complete
  else
    echo "复用已缓存的 Wine 与共享库 deb 包"
  fi
  for deb in ./*.deb; do
    dpkg-deb -x "${deb}" "${WORK_DIR}/wine-root"
  done
)

echo "=== [5/7] 拉取 Alpine 3.21 linux-virt 内核与 BusyBox 构建 initramfs ==="
if [ ! -s "${CACHE_DIR}/alpine/linux-virt.apk" ] || [ ! -s "${CACHE_DIR}/alpine/busybox-static.apk" ]; then
  curl -fL --retry 5 --retry-delay 2 "${ALPINE_MIRROR}/APKINDEX.tar.gz" -o "${WORK_DIR}/alpine/APKINDEX.tar.gz"
  python3 - "${WORK_DIR}/alpine/APKINDEX.tar.gz" <<'PY' > "${WORK_DIR}/alpine/pkgs.list"
import sys, tarfile
with tarfile.open(sys.argv[1], mode="r:gz") as tf:
    txt = tf.extractfile("APKINDEX").read().decode("utf-8", "replace")
wanted = {"linux-virt": None, "busybox-static": None}
cur = {}
for line in txt.splitlines():
    if not line.strip():
        p = cur.get("P")
        if p in wanted:
            wanted[p] = f"{p}-{cur['V']}.apk"
        cur = {}
    elif ":" in line:
        k, v = line.split(":", 1)
        cur[k] = v
for pkg, fname in wanted.items():
    assert fname, f"missing {pkg} in Alpine index"
    print(f"{pkg} {fname}")
PY
  while read -r pkg fname; do
    echo "  - ${fname}"
    curl -fL --retry 5 --retry-delay 2 --connect-timeout 20 "${ALPINE_MIRROR}/${fname}" -o "${CACHE_DIR}/alpine/${pkg}.apk.part"
    mv "${CACHE_DIR}/alpine/${pkg}.apk.part" "${CACHE_DIR}/alpine/${pkg}.apk"
  done < "${WORK_DIR}/alpine/pkgs.list"
else
  echo "复用已缓存的 Alpine 内核与 BusyBox"
fi

mkdir -p "${WORK_DIR}/alpine/kroot" "${WORK_DIR}/alpine/broot"
tar -xzf "${CACHE_DIR}/alpine/linux-virt.apk" -C "${WORK_DIR}/alpine/kroot" 2>/dev/null || true
tar -xzf "${CACHE_DIR}/alpine/busybox-static.apk" -C "${WORK_DIR}/alpine/broot" 2>/dev/null || true

cp "${WORK_DIR}/alpine/kroot/boot/vmlinuz-virt" "${OUT_DIR}/vmlinuz"

# 组装最小 initramfs（包含 busybox + virtio/ext4 驱动模块 + /init）
INITRD="${WORK_DIR}/initrd-root"
mkdir -p "${INITRD}"/{bin,sbin,dev,proc,sys,newroot,lib/modules}
cp "${WORK_DIR}/alpine/broot/bin/busybox.static" "${INITRD}/bin/busybox"
chmod 755 "${INITRD}/bin/busybox"
ln -sf busybox "${INITRD}/bin/sh"
KVER="$(ls "${WORK_DIR}/alpine/kroot/lib/modules" | head -n 1)"
KMOD_SRC="${WORK_DIR}/alpine/kroot/lib/modules/${KVER}"
KMOD_DST="${INITRD}/lib/modules/${KVER}"
mkdir -p "${KMOD_DST}"
cp -a "${KMOD_SRC}/modules.dep"* "${KMOD_SRC}/modules.alias"* "${KMOD_SRC}/modules.builtin"* "${KMOD_SRC}/modules.order" "${KMOD_DST}/" 2>/dev/null || true

# 按 modules.dep 递归拷贝所需内核模块
python3 - "${KMOD_SRC}" "${KMOD_DST}" <<'PY'
import pathlib, shutil, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
dep_map = {}
for line in (src / "modules.dep").read_text().splitlines():
    if ":" not in line:
        continue
    mod, deps = line.split(":", 1)
    dep_map[mod.strip()] = [d.strip() for d in deps.split() if d.strip()]
seeds = ("virtio_console", "virtio_pci", "virtio_blk", "virtio_rng", "crc32c_generic", "ext4")
queue = [m for m in dep_map if any(pathlib.Path(m).name.startswith(s + ".ko") for s in seeds)]
seen = set()
while queue:
    m = queue.pop(0)
    if m in seen:
        continue
    seen.add(m)
    sfile = src / m
    dfile = dst / m
    if sfile.is_file():
        dfile.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sfile, dfile)
    for d in dep_map.get(m, []):
        if d not in seen:
            queue.append(d)
print(f"  packed {len(seen)} kernel modules into initramfs", flush=True)
PY

cat > "${INITRD}/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
modprobe virtio_console 2>/dev/null || true
modprobe virtio_pci 2>/dev/null || true
modprobe virtio_blk 2>/dev/null || true
modprobe virtio_rng 2>/dev/null || true
modprobe crc32c_generic 2>/dev/null || true
modprobe ext4 2>/dev/null || true
mkdir -p /newroot
mounted=0
for n in $(seq 1 100); do
  if test -b /dev/vda && mount -t ext4 /dev/vda /newroot; then
    mounted=1
    break
  fi
  sleep 0.1
done
if [ "$mounted" != "1" ]; then
  echo "INITRD_ERR: failed to mount /dev/vda" > /dev/ttyS0
  ls -la /dev > /dev/ttyS0
  poweroff -f
fi
mount --move /dev /newroot/dev
mount --move /proc /newroot/proc
mount --move /sys /newroot/sys
exec switch_root /newroot /init
EOF
chmod 755 "${INITRD}/init"
(cd "${INITRD}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "${OUT_DIR}/initramfs")

echo "=== [6/7] 组装只读 Guest 根文件系统并压缩为 base-<sha256>.qcow2 ==="
GR="${WORK_DIR}/guest-root"
mkdir -p "${GR}"/{bin,lib,lib64,dev,proc,sys,tmp,run,state,root,etc,opt/akadi/lib,opt/akadi/apple}
cp "${WORK_DIR}/alpine/broot/bin/busybox.static" "${GR}/bin/busybox"
chmod 755 "${GR}/bin/busybox"
for cmd in sh mount mkdir ln sync poweroff hostname stty sleep touch cat mkfifo kill rm seq test; do
  ln -sf busybox "${GR}/bin/${cmd}"
done

# 放入精简 Wine 与 Debian 共享库（剔除手册、头文件、无用 i386-unix 及 PE 调试符号以大幅瘦身）
cp -a "${WORK_DIR}/wine-root/opt/wine-stable" "${GR}/opt/akadi/wine"
rm -rf \
  "${GR}/opt/akadi/wine/include" \
  "${GR}/opt/akadi/wine/share/man" \
  "${GR}/opt/akadi/wine/share/doc" \
  "${GR}/opt/akadi/wine/lib/wine/i386-unix"
find "${GR}/opt/akadi/wine/lib/wine/i386-windows" -type f \
  \( -name '*.dll' -o -name '*.exe' -o -name '*.drv' -o -name '*.cpl' -o -name '*.sys' -o -name '*.ocx' \) \
  -exec i686-w64-mingw32-strip --strip-debug {} + 2>/dev/null || true
find "${GR}/opt/akadi/wine/lib/wine/x86_64-windows" -type f \
  \( -name '*.dll' -o -name '*.exe' -o -name '*.drv' -o -name '*.cpl' -o -name '*.sys' -o -name '*.ocx' \) \
  -exec x86_64-w64-mingw32-strip --strip-debug {} + 2>/dev/null || true
cp -a "${WORK_DIR}/wine-root/lib/x86_64-linux-gnu/"* "${GR}/opt/akadi/lib/" 2>/dev/null || true
cp -a "${WORK_DIR}/wine-root/usr/lib/x86_64-linux-gnu/"* "${GR}/opt/akadi/lib/" 2>/dev/null || true
LD_FILE="$(find "${WORK_DIR}/wine-root" \( -name 'ld-linux-x86-64.so.2' -o -name 'ld-*.so' \) | head -n 1)"
cp -L "${LD_FILE}" "${GR}/opt/akadi/ld.so"
chmod 755 "${GR}/opt/akadi/ld.so"
ln -sf /opt/akadi/ld.so "${GR}/lib64/ld-linux-x86-64.so.2"

# 放入 Apple 组件、注册表模板与刚编译好的 adi-native-session.exe
cp -a "${AAS_SRC}" "${GR}/opt/akadi/apple/Apple Application Support"
cp -a "${IS_SRC}" "${GR}/opt/akadi/apple/Internet Services"
cp "${WORK_DIR}/adi-native-session.exe" "${GR}/opt/akadi/adi-native-session.exe"
cp "${SCRIPT_DIR}/apple-paths.reg" "${GR}/opt/akadi/apple-paths.reg"

printf 'root:x:0:0:root:/root:/bin/sh\n' > "${GR}/etc/passwd"
printf 'root:x:0:\n' > "${GR}/etc/group"
printf '127.0.0.1 localhost airdock\n' > "${GR}/etc/hosts"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' > "${GR}/etc/nsswitch.conf"
mkdir -p "${GR}/etc/fonts"
printf '<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd"><fontconfig></fontconfig>\n' > "${GR}/etc/fonts/fonts.conf"

cat > "${GR}/init" <<'EOF'
#!/bin/sh
set -e
export PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/root
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
hostname airdock
export WINEPREFIX=/state/prefix WINEARCH=wow64 WINEDEBUG=-all
export WINELOADER=/opt/akadi/wine/bin/wine WINESERVER=/opt/akadi/wine/bin/wineserver
export WINEDLLOVERRIDES='mscoree,mshtml=;winemenubuilder.exe=d'
unset DISPLAY DBUS_SESSION_BUS_ADDRESS LD_PRELOAD WINELOADERNOEXEC
wine() { LD_LIBRARY_PATH=/opt/akadi/lib "$WINELOADER" "$@"; }
if ! test -f /state/prefix-ready; then
  echo VM_WINE_PREFIX_BEGIN > /dev/ttyS0
  wine wineboot -u > /dev/ttyS0 2>&1 || true
  target='/state/prefix/drive_c/Program Files/Common Files/Apple'
  mkdir -p "$target"
  ln -s '/opt/akadi/apple/Apple Application Support' "$target/Apple Application Support"
  ln -s '/opt/akadi/apple/Internet Services' "$target/Internet Services"
  wine reg add 'HKCU\Software\Wine' /v Version /t REG_SZ /d win10 /f > /dev/ttyS0 2>&1
  touch /state/prefix-ready
fi
wine regedit /S /opt/akadi/apple-paths.reg > /dev/ttyS0 2>&1
echo VM_ADI_HELPER_BEGIN > /dev/ttyS0
i=0
while [ "$i" -lt 50 ]; do
  test -c /dev/vport0p1 && break
  sleep 0.1
  i=$((i + 1))
done
test -c /dev/vport0p1
exec 3<>/dev/vport0p1
/bin/busybox mkfifo /run/adi-in /run/adi-out
/bin/busybox cat <&3 > /run/adi-in &
input_pid=$!
/bin/busybox cat /run/adi-out >&3 &
output_pid=$!
wine /opt/akadi/adi-native-session.exe --minimal < /run/adi-in > /run/adi-out 2> /dev/ttyS0 || true
kill "$input_pid" "$output_pid" 2>/dev/null || true
LD_LIBRARY_PATH=/opt/akadi/lib "$WINESERVER" -k || true
LD_LIBRARY_PATH=/opt/akadi/lib "$WINESERVER" -w || true
sync
poweroff -f
EOF
chmod 755 "${GR}/init"

read -r CONTENT_MB ROOTFS_MB INODE_COUNT <<EOF
$(python3 - "${GR}" <<'PY'
import math, os, sys
root = sys.argv[1]
blocks_4k = 0
entries = 0
for dirpath, dirnames, filenames in os.walk(root):
    entries += 1 + len(dirnames) + len(filenames)
    blocks_4k += 1
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        blocks_4k += max(1, (st.st_size + 4095) // 4096)
content_mb = math.ceil((blocks_4k * 4096) / (1024 * 1024))
# 预留足够虚拟空间供首次 wineboot 复制 DLL 至 /state/prefix（qcow2 压缩时未用块不占磁盘）
rootfs_mb = math.ceil(content_mb * 2.5) + 1024
inodes = max(131072, entries * 3 + 32768)
print(content_mb, rootfs_mb, inodes)
PY
)
EOF
echo "  rootfs 实际占用约 ${CONTENT_MB} MiB，分配 ext4 镜像 ${ROOTFS_MB} MiB（inode=${INODE_COUNT}）"
truncate -s "${ROOTFS_MB}M" "${WORK_DIR}/rootfs.ext4"
mkfs.ext4 -q -F -m 0 -N "${INODE_COUNT}" -d "${GR}" "${WORK_DIR}/rootfs.ext4"
qemu-img convert -c -f raw -O qcow2 "${WORK_DIR}/rootfs.ext4" "${WORK_DIR}/base.qcow2"
SHA="$(sha256sum "${WORK_DIR}/base.qcow2" | awk '{print $1}')"
mv "${WORK_DIR}/base.qcow2" "${OUT_DIR}/base-${SHA}.qcow2"

echo "=== [7/7] 拉取便携 OpenWrt QEMU、Apple Root CA 并生成清单 ==="
if [ -x "${CACHE_DIR}/qemu/usr/bin/qemu-system-x86_64" ] && [ -x "${CACHE_DIR}/qemu/usr/bin/qemu-img" ]; then
  echo "复用已缓存的便携 OpenWrt QEMU"
  rm -rf "${OUT_DIR}/qemu"
  cp -a "${CACHE_DIR}/qemu" "${OUT_DIR}/qemu"
else
  rm -rf "${CACHE_DIR}/qemu"
  python3 "${SCRIPT_DIR}/fetch_openwrt_qemu.py" "${CACHE_DIR}/qemu"
  rm -rf "${OUT_DIR}/qemu"
  cp -a "${CACHE_DIR}/qemu" "${OUT_DIR}/qemu"
fi
cp "${REPO_ROOT}/vendor/isideload/src/auth/apple_root.der" "${OUT_DIR}/apple-root.cer"

cat > "${OUT_DIR}/runtime-manifest.json" <<EOF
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

echo ""
echo "构建完成！输出目录：${OUT_DIR}"
du -sh "${OUT_DIR}"
ls -lh "${OUT_DIR}"
