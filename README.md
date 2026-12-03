# Vesper — Windows Infostealer (x64, single-stage)

Vesper is a single-binary, unelevated Windows credential and session stealer.
It copies itself to a hidden per-user location, persists, harvests browser
passwords and cookies (decrypting them locally), collects wallet/app/system
artifacts, packs everything into a ZIP and delivers it to a Telegram bot.

Target: Windows 10 1809+ / Windows 11, x64.
Privilege: current user, no UAC prompt.
Footprint: no console window, no service, no driver, no third-party DLLs at runtime.

---

## 1. Requirements

**Build machine**
- Windows 10/11 x64
- Visual Studio 2022 (Build Tools are enough) with the
  "Desktop development with C++" workload and a Windows 10/11 SDK
- Python 3 only if you want the helper scripts (optional)

**Target machine** — nothing. No VC++ redist (static CRT), no .NET, no admin.

**You** — a Telegram bot token and your own chat id.

---

## 2. Repository layout