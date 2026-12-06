#!/usr/bin/env python3
"""Fetch portable x86_64 OpenWrt QEMU binaries and shared libs into <out>/qemu/."""
import gzip
import io
import pathlib
import sys
import tarfile
import urllib.request

OPENWRT_RELEASE = "24.10.0"
FEEDS = [
    f"https://downloads.openwrt.org/releases/{OPENWRT_RELEASE}/packages/x86_64/base",
    f"https://downloads.openwrt.org/releases/{OPENWRT_RELEASE}/packages/x86_64/packages",
]
# Base system libs already present on every OpenWrt / iStoreOS router
SKIP_DEPS = {
    "libc",
    "libgcc1",
    "libpthread",
    "librt",
    "libatomic1",
    "kernel",
}
SEED_PKGS = [
    "qemu-x86_64-softmmu",
    "qemu-img",
    "qemu-firmware-seabios",
]


def fetch_bytes(url: str) -> bytes:
    import time
    last_err = None
    for attempt in range(1, 5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "AirDock-Builder/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read()
        except Exception as e:
            last_err = e
            if attempt < 4:
                time.sleep(2 * attempt)
    raise last_err


def parse_index(base_url: str):
    raw = gzip.decompress(fetch_bytes(f"{base_url}/Packages.gz")).decode("utf-8", "replace")
    pkgs = {}
    cur = {}
    for line in raw.splitlines():
        if not line.strip():
            if "Package" in cur:
                cur["_base"] = base_url
                pkgs[cur["Package"]] = cur
            cur = {}
            continue
        if ":" in line and not line[0].isspace():
            k, v = line.split(":", 1)
            cur[k.strip()] = v.strip()
    if "Package" in cur:
        cur["_base"] = base_url
        pkgs[cur["Package"]] = cur
    return pkgs


def resolve_closure(index: dict, seeds: list[str]) -> list[dict]:
    seen = set()
    queue = list(seeds)
    out = []
    # Map Provides -> Package name
    provides = {}
    for name, info in index.items():
        for prov in info.get("Provides", "").split(","):
            p = prov.strip().split()[0] if prov.strip() else ""
            if p and p not in provides:
                provides[p] = name

    while queue:
        pkg_name = queue.pop(0)
        if pkg_name in SKIP_DEPS or pkg_name in seen:
            continue
        if pkg_name not in index and pkg_name in provides:
            pkg_name = provides[pkg_name]
        if pkg_name not in index or pkg_name in seen:
            continue
        seen.add(pkg_name)
        info = index[pkg_name]
        out.append(info)
        for dep_raw in info.get("Depends", "").split(","):
            dep = dep_raw.strip().split(" ", 1)[0]
            # Strip version constraints or alternatives
            dep = dep.split("(")[0].strip()
            if dep and dep not in seen and dep not in SKIP_DEPS:
                queue.append(dep)
    return out


def extract_ipk_into(ipk_bytes: bytes, dest_root: pathlib.Path):
    with tarfile.open(fileobj=io.BytesIO(ipk_bytes), mode="r:*") as outer:
        data_member = next(m for m in outer.getmembers() if m.name.endswith("data.tar.gz"))
        data_bytes = outer.extractfile(data_member).read()
    with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:gz") as tf:
        for m in tf.getmembers():
            rel = m.name.lstrip("./")
            if not rel:
                continue
            parts = pathlib.PurePosixPath(rel).parts
            if ".." in parts:
                continue
            # Only keep binaries, shared libs, and QEMU firmware data
            keep = (
                rel.startswith("usr/bin/qemu-system-x86_64")
                or rel.startswith("usr/bin/qemu-img")
                or rel.startswith("usr/lib/")
                or rel.startswith("lib/")
                or rel.startswith("usr/share/qemu/")
            )
            if not keep:
                continue
            # Consolidate /lib/*.so* into usr/lib/ so one LD_LIBRARY_PATH covers all
            if rel.startswith("lib/"):
                target_rel = "usr/" + rel
            else:
                target_rel = rel
            dest = dest_root / target_rel
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif m.issym():
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                dest.symlink_to(m.linkname)
            elif m.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tf.extractfile(m).read())
                dest.chmod(m.mode & 0o777)


def main():
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <output-qemu-dir>")
    dest = pathlib.Path(sys.argv[1])
    dest.mkdir(parents=True, exist_ok=True)

    index = {}
    for feed in FEEDS:
        print(f"[qemu] reading index {feed} ...", flush=True)
        index.update(parse_index(feed))

    closure = resolve_closure(index, SEED_PKGS)
    print(f"[qemu] fetching {len(closure)} OpenWrt x86_64 packages ...", flush=True)
    for info in closure:
        url = f"{info['_base']}/{info['Filename']}"
        print(f"  - {info['Package']} ({info['Version']})", flush=True)
        extract_ipk_into(fetch_bytes(url), dest)

    for b in ("usr/bin/qemu-system-x86_64", "usr/bin/qemu-img"):
        p = dest / b
        if not p.is_file():
            sys.exit(f"missing expected binary {p}")
    print("[qemu] portable QEMU ready:", dest)


if __name__ == "__main__":
    main()
