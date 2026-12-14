"""Verify that a release IPK contains the intended self-contained x86_64 build."""

import hashlib
import io
import struct
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def contents(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        items = {}
        for entry in archive:
            path = entry.name.removeprefix("./")
            if entry.isdir():
                continue
            assert (
                entry.isfile()
                and not path.startswith("/")
                and ".." not in Path(path).parts
            )
            assert path not in items
            items[path] = archive.extractfile(entry).read()
        return items


def verify(ipk, binary):
    version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf8"))["package"][
        "version"
    ]
    assert ipk.name == f"luci-app-airdock_{version}-1_x86_64.ipk"
    package = contents(ipk.read_bytes())
    assert set(package) == {"control.tar.gz", "data.tar.gz", "debian-binary"}
    control = contents(package["control.tar.gz"])
    fields = dict(
        row.split(": ", 1) for row in control["control"].decode().splitlines()
    )
    assert (fields["Package"], fields["Version"], fields["Architecture"]) == (
        "luci-app-airdock",
        version + "-1",
        "x86_64",
    )
    assert control["conffiles"].strip() == b"/etc/config/airdock"
    for script in ["prerm", "postinst"]:
        assert control[script] == (
            ROOT / "packaging/control" / script
        ).read_bytes().replace(b"\r\n", b"\n")
    data = contents(package["data.tar.gz"])
    paths = {
        "etc/init.d/airdock": "packaging/init.d/airdock",
        "etc/config/airdock": "packaging/uci/airdock",
        "usr/lib/lua/luci/controller/airdock.lua": "luci/controller/airdock.lua",
        "usr/share/luci/menu.d/luci-app-airdock.json": "luci/menu.d/luci-app-airdock.json",
        "usr/share/rpcd/acl.d/luci-app-airdock.json": "luci/acl.d/luci-app-airdock.json",
        "www/luci-static/resources/view/airdock/main.js": "luci/view/airdock/main.js",
    }
    elf = data.pop("usr/bin/airdock")
    assert set(data) == set(paths)
    for path, source in paths.items():
        assert data[path] == (ROOT / source).read_bytes().replace(b"\r\n", b"\n"), path
    assert (
        elf == binary.read_bytes()
        and elf[:6] == b"\x7fELF\x02\x01"
        and struct.unpack_from("<H", elf, 18)[0] == 62
    )
    assert (ROOT / "src/web/airdock.html").read_bytes() in elf
    offset = struct.unpack_from("<Q", elf, 32)[0]
    size, count = struct.unpack_from("<HH", elf, 54)
    for n in range(count):
        segment = struct.unpack_from("<IIQQQQQQ", elf, offset + size * n)
        assert segment[0] != 3, "PT_INTERP"
        if segment[0] == 2:
            assert all(
                tag != 1
                for tag, _ in struct.iter_unpack(
                    "<QQ", elf[segment[2] : segment[2] + segment[5]]
                )
            ), "DT_NEEDED"
    print("Checked IPK, scripts, UI, static ELF and version", version)
    print("Binary", hashlib.sha256(elf).hexdigest())
    print("Package", hashlib.sha256(ipk.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions are required")
    verify(Path(sys.argv[1]), Path(sys.argv[2]))
