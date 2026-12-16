"""Static file scanner for fake cheats / stealers.

Never runs the file: it only reads its bytes, like the x64dbg "string references" step,
plus unpacking PyInstaller archives and decoding base64, where stealers usually hide webhooks.

Usage:  py -3 scanner.py <file or folder> [...]
"""
import base64
import hashlib
import math
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

WEBHOOK = re.compile(rb"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,80}")
TG_TOKEN = re.compile(rb"\b\d{8,10}:AA[\w-]{33}\b")
URL = re.compile(rb"https?://[\w.-]+\.[a-z]{2,}(?:/[\w./?=&%~+-]*)?", re.I)
B64 = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

# Things a stealer touches: Discord tokens, browser passwords, crypto wallets, keylogging.
KEYWORDS = [
    "local storage\\leveldb", "discord_desktop_core", "login data", "web data", "cookies",
    "cryptunprotectdata", "exodus", "metamask", "wallet", "ipify", "ip-api.com",
    "getasynckeystate", "setwindowshookex", "api.telegram.org", "roblosecurity",
    "\\appdata\\roaming\\discord", "tokens", "virtualbox", "sandboxie",
]

MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def zlib_try(blob):
    try:
        return zlib.decompress(blob)
    except zlib.error:
        return None


def pyinstaller_entries(data):
    """Yield (name, decompressed bytes) from a PyInstaller CArchive, or nothing if not one."""
    pos = data.rfind(MEI_MAGIC)
    if pos < 0:
        return
    # shortcut: assumes the 88-byte cookie of PyInstaller >= 2.1, older 2.0 builds are rare now
    pkg_len, toc_off, toc_len, _pyver = struct.unpack("!IIII", data[pos + 8:pos + 24])
    pkg_start = pos + 88 - pkg_len
    toc = data[pkg_start + toc_off:pkg_start + toc_off + toc_len]
    i = 0
    while i + 18 <= len(toc):
        size, epos, csize, _usize, flag, typ = struct.unpack("!iIIIBc", toc[i:i + 18])
        if size <= 18:
            break
        name = toc[i + 18:i + size].rstrip(b"\0").decode(errors="replace")
        blob = data[pkg_start + epos:pkg_start + epos + csize]
        if flag:
            blob = zlib_try(blob) or blob
        if typ == b"z":  # PYZ: each bundled module is its own zlib stream
            for m in re.finditer(rb"\x78[\x9c\xda\x01\x5e]", blob):
                d = zlib.decompressobj()
                try:
                    out = d.decompress(blob[m.start():])
                except zlib.error:
                    continue
                if out:
                    yield f"{name} (module @{m.start()})", out
        else:
            yield name, blob
        i += size


def readable(blob):
    """ASCII text plus UTF-16 strings (.NET stores its strings as UTF-16)."""
    return blob + b"\n" + b"\n".join(s.replace(b"\x00", b"") for s in UTF16.findall(blob))


def base64_layers(text):
    out = []
    for m in B64.findall(text):
        try:
            dec = base64.b64decode(m + b"=" * (-len(m) % 4), validate=True)
        except ValueError:
            continue
        if dec and sum(32 <= b < 127 for b in dec) / len(dec) > 0.9:
            out.append(dec)
    return b"\n".join(out)


def scan(path):
    data = Path(path).read_bytes()  # shortcut: whole file in memory, fine below a few hundred MB
    r = {
        "path": str(path), "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
        "entropy": round(entropy(data), 2), "types": [], "webhooks": {}, "telegram": {},
        "keywords": set(), "urls": set(),
    }
    if data[:2] == b"MZ":
        r["types"].append("Windows EXE/DLL")
    if b"_CorExeMain" in data or b"_CorDllMain" in data:
        r["types"].append(".NET")
    if b"UPX0" in data and b"UPX1" in data:
        r["types"].append("UPX packed")

    sources = [("file", readable(data))]
    entries = list(pyinstaller_entries(data))
    if entries:
        r["types"].append(f"PyInstaller ({len(entries)} parts)")
        sources += [(f"PyInstaller: {n}", readable(b)) for n, b in entries]
    sources += [(f"{label} [base64]", dec) for label, text in sources if (dec := base64_layers(text))]

    for label, text in sources:
        low = text.lower()
        for m in WEBHOOK.findall(text):
            r["webhooks"].setdefault(m.decode(), label)
        for m in TG_TOKEN.findall(text):
            r["telegram"].setdefault(m.decode(), label)
        r["keywords"].update(k for k in KEYWORDS if k.encode() in low)
        r["urls"].update(u.decode() for u in URL.findall(text))

    if r["webhooks"] or r["telegram"]:
        r["verdict"] = "DANGER - sends data to Discord/Telegram"
    elif len(r["keywords"]) >= 3:
        r["verdict"] = "SUSPICIOUS - stealer-like behavior"
    else:
        r["verdict"] = "Nothing obvious found (not a guarantee - check VirusTotal too)"
    return r


def report(r):
    print("=" * 70)
    print(f"File:     {r['path']}  ({r['size']:,} bytes)")
    print(f"SHA256:   {r['sha256']}")
    print(f"MD5:      {r['md5']}")
    print(f"Type:     {', '.join(r['types']) or 'unknown'}   entropy {r['entropy']}"
          + ("  (high: packed/encrypted)" if r["entropy"] > 7.2 else ""))
    print(f"VERDICT:  {r['verdict']}")
    for url, where in r["webhooks"].items():
        print(f"  [!] Discord webhook ({where}):\n      {url}")
        print(f'      kill it:  Invoke-RestMethod -Method Delete -Uri "{url}"')
    for tok, where in r["telegram"].items():
        print(f"  [!] Telegram bot token ({where}): {tok}")
    if r["keywords"]:
        print(f"  Suspicious strings: {', '.join(sorted(r['keywords']))}")
    urls = sorted(r["urls"] - set(r["webhooks"]))
    if urls:
        print(f"  URLs ({len(urls)}): " + ", ".join(urls[:15]) + (" ..." if len(urls) > 15 else ""))
    if ".NET" in r["types"]:
        print("  Next step: open in dnSpy to read the full C# code.")
    elif any(t.startswith("PyInstaller") for t in r["types"]):
        print("  Next step: pyinstxtractor + pylingual.io to read the Python code.")
    elif "Windows EXE/DLL" in r["types"]:
        print("  Next step: x64dbg > Search for > String references.")
    print(f"  VirusTotal: https://www.virustotal.com/gui/file/{r['sha256']}")


def main(args):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not args:
        print(__doc__)
        return 1
    for a in args:
        p = Path(a)
        files = [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else [p]
        for f in files:
            try:
                report(scan(f))
            except OSError as e:
                print(f"Cannot read {f}: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
