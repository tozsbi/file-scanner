"""Self-check for scanner.py using harmless fake samples. Run: py -3 test_scanner.py"""
import base64
import struct
import tempfile
import zlib
from pathlib import Path

from scanner import MEI_MAGIC, scan

HOOK = b"https://discord.com/api/webhooks/123456789012345678/" + b"a" * 68
JUNK = b"MZ" + bytes(range(256)) * 4


def fake_pyinstaller(payload):
    entry = zlib.compress(payload)
    name = b"main".ljust(16, b"\0")
    toc = struct.pack("!iIIIBc", 18 + len(name), 0, len(entry), len(payload), 1, b"s") + name
    pkg = entry + toc
    cookie = MEI_MAGIC + struct.pack("!IIII", len(pkg) + 88, len(entry), len(toc), 312) + b"python312.dll".ljust(64, b"\0")
    return JUNK + pkg + cookie


cases = {
    "ascii.exe": (JUNK + HOOK, True),
    "utf16.exe": (JUNK + b"_CorExeMain" + HOOK.decode().encode("utf-16-le"), True),
    "b64.exe": (JUNK + base64.b64encode(HOOK), True),
    "pyinst.exe": (fake_pyinstaller(b"x = '" + HOOK + b"'"), True),
    "clean.exe": (JUNK + b"hello world https://example.com/page", False),
}

with tempfile.TemporaryDirectory() as d:
    for fname, (data, has_hook) in cases.items():
        p = Path(d, fname)
        p.write_bytes(data)
        r = scan(p)
        assert bool(r["webhooks"]) == has_hook, (fname, r["webhooks"])
        if has_hook:
            assert HOOK.decode() in r["webhooks"], fname
    assert any(t.startswith("PyInstaller") for t in scan(Path(d, "pyinst.exe"))["types"])
    assert "PyInstaller: main" in scan(Path(d, "pyinst.exe"))["webhooks"].values()
    assert ".NET" in scan(Path(d, "utf16.exe"))["types"]
    assert scan(Path(d, "clean.exe"))["verdict"].startswith("Nothing")

print("all tests passed")
