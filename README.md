# file-scanner

A small static scanner that finds Discord-webhook and Telegram-bot stealers hidden in fake cheats and game tools, **without ever running the file**.

## What it does

- Prints the file's SHA256 and MD5, with a ready VirusTotal link.
- Detects the program type: plain EXE, .NET, PyInstaller (Python), or UPX-packed.
- Searches for **Discord webhook URLs** and **Telegram bot tokens** in:
  - plain text and UTF-16 strings
  - base64-encoded strings
  - the compressed contents of PyInstaller executables
- Flags stealer-like strings: Discord token paths, browser password stores, crypto wallets, keyloggers.
- If it finds a webhook, it prints a ready command to delete it, so stolen data stops reaching the attacker.

## Usage

Needs Python 3.8 or newer. No packages to install.

```powershell
py -3 scanner.py "C:\Users\you\Downloads\file.exe"
py -3 scanner.py "C:\Users\you\Downloads"
```

## Verdicts

| Verdict | Meaning |
|---|---|
| 🔴 `DANGER` | Found a webhook or Telegram token: the file sends data to someone |
| 🟡 `SUSPICIOUS` | Found 3 or more stealer-like strings. **Check it yourself**: common words like `cookies` also appear in many clean programs |
| 🟢 `Nothing obvious found` | Nothing clear was found. **This is not a guarantee the file is clean** |

## Limits

- It does not stop programs while they run. It is not a replacement for an antivirus.
- It cannot see through strong obfuscation (PyArmor, .NET obfuscators).
- It does not open RAR or ZIP archives. Extract first, **inside a VM**, then scan.

## Tests

```powershell
py -3 test_scanner.py
```

## License

MIT
