#!/usr/bin/env python3
"""纯标准库 OpenWrt IPK 打包脚本（零 glibc .so，零 Python 运行依赖，纯 MIT 产物）。"""
import argparse
import gzip
import io
import pathlib
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def make_tar_gz(entries, include_dirs=False):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        if include_dirs:
            dirs = set()
            for arcname, _, _ in entries:
                parts = pathlib.PurePosixPath(arcname).parts
                cur = []
                for p in parts[:-1]:
                    cur.append(p)
                    d = "/".join(cur)
                    if d != ".":
                        dirs.add(d)
            for d in sorted(dirs):
                ti = tarfile.TarInfo(name=d + "/")
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = 1767225600
                tf.addfile(ti)
        for arcname, data, mode in entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 1767225600
            tf.addfile(ti, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def read_lf(path: pathlib.Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--version", default="0.4.0-1")
    parser.add_argument("--arch", default="x86_64")
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()

    bin_bytes = args.binary.read_bytes()
    data_entries = [
        ("./usr/bin/airdock", bin_bytes, 0o755),
        ("./etc/init.d/airdock", read_lf(ROOT / "packaging/init.d/airdock"), 0o755),
        ("./etc/config/airdock", read_lf(ROOT / "packaging/uci/airdock"), 0o600),
        (
            "./usr/lib/lua/luci/controller/airdock.lua",
            read_lf(ROOT / "luci/controller/airdock.lua"),
            0o644,
        ),
        (
            "./usr/share/luci/menu.d/luci-app-airdock.json",
            read_lf(ROOT / "luci/menu.d/luci-app-airdock.json"),
            0o644,
        ),
        (
            "./usr/share/rpcd/acl.d/luci-app-airdock.json",
            read_lf(ROOT / "luci/acl.d/luci-app-airdock.json"),
            0o644,
        ),
        (
            "./www/luci-static/resources/view/airdock/main.js",
            read_lf(ROOT / "luci/view/airdock/main.js"),
            0o644,
        ),
    ]
    data_tar = make_tar_gz(data_entries, include_dirs=True)
    installed_size = sum(len(d) for _, d, _ in data_entries)

    control_txt = (
        f"Package: luci-app-airdock\n"
        f"Version: {args.version}\n"
        f"Depends: libc, luci-base, luci-compat\n"
        f"Section: luci\n"
        f"Architecture: {args.arch}\n"
        f"Installed-Size: {installed_size}\n"
        f"License: MIT\n"
        f"Description: Lightweight single-binary iOS sideloading, auto-renewal, and TXM JIT manager for OpenWrt/iStoreOS.\n"
    ).encode("utf-8")

    conffiles = b"/etc/config/airdock\n"
    control_entries = [
        ("./control", control_txt, 0o644),
        ("./conffiles", conffiles, 0o644),
        ("./postinst", read_lf(ROOT / "packaging/control/postinst"), 0o755),
        ("./prerm", read_lf(ROOT / "packaging/control/prerm"), 0o755),
    ]
    control_tar = make_tar_gz(control_entries)

    ipk_entries = [
        ("./debian-binary", b"2.0\n", 0o644),
        ("./control.tar.gz", control_tar, 0o644),
        ("./data.tar.gz", data_tar, 0o644),
    ]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(make_tar_gz(ipk_entries))
    print(f"Built {args.out} ({args.out.stat().st_size} bytes, installed_size={installed_size})")


if __name__ == "__main__":
    main()
