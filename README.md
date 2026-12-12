# IPTV Explorer

Browse, preview and download from your own IPTV subscriptions (Xtream Codes or M3U), using **one connection only**. The account never sees a second "TV".

Use it only with services and content you are authorized to access.

## Download

Get the latest version from **[Releases](../../releases/latest)**:

| Computer | File | First start |
|---|---|---|
| Windows 10/11 | `IPTV-Explorer-Windows.exe` | Double-click. If Windows shows "Windows protected your PC", click **More info → Run anyway** (the app is not code-signed). |
| Mac (Apple Silicon or Intel) | `IPTV-Explorer-Mac.zip` | Unzip and move **IPTV Explorer** to Applications. Open it. If macOS says it can't verify the app, open **System Settings → Privacy & Security** and click **Open Anyway** (once). |

No Python or other software is needed. The app has no window of its own: it opens in your browser. Opening the app again brings the page back. Stop it with **Quit** at the top of the page.

### Updates

At every start the app checks this repository's latest release and, if there is a newer version, downloads it, verifies its SHA-256 fingerprint, replaces itself and restarts. It never does this while a download or playback is running. The **Update** button does the same on demand.

## What it does

- **Connections:** Xtream Codes (server, username, password), M3U URL, local M3U file. Server info shows account status, expiry and connections in use.
- **Saved servers:** tick "Remember this server" when connecting (on by default). Passwords are stored encrypted: Windows DPAPI on Windows, a key in the Mac Keychain on Mac.
- **Explorer:** All / Movies / Series / Live TV, search in English and Arabic (spelling variants like ى/ي and ة/ه match), categories, expandable series with seasons and episodes, copy links, CSV export (credentials removed).
- **Downloads:** one file at a time, in order, resumable. Pause, resume/retry, redownload, remove. Choose the folder. Optional sleep (Windows, Mac) or shutdown (Windows) when the queue finishes.
- **Preview of downloads:** right-click a row in Downloads (or press **Preview**) to watch the part already on your disk, even while it is still downloading. This reads your disk and uses no connection to the server.
- **Playback in the browser:** MP4 directly. TS (live channels), MKV and other formats need **ffmpeg** (see below). **Open in VLC** also works.

### The one-connection rule (strict)

- While a file is downloading, preview from the server is refused. Press **Pause all**, then play.
- While you are previewing, downloads wait and continue when you stop playback.
- Every request (login, catalog, downloads, playback, retries) passes through a single gate. Between stream connections the app waits 3 seconds, so the server always sees the previous one closed.
- If a server refuses video requests (HTTP 401/403), the app tries a few common methods one after another, never at the same time, remembers what works, and otherwise tells you why (for example, the account is busy on another device).
- **Copy links** gives the original stream URLs. A player that uses them directly connects on its own, outside this app's control. **Copy safe local links** keeps you inside the rule.

### ffmpeg (for TS / MKV / live in the browser)

- **Mac:** `brew install ffmpeg`, or put a downloaded `ffmpeg` file next to the app (or in `~/.config/IPTVExplorer/`).
- **Windows:** put `ffmpeg.exe` next to `IPTV-Explorer-Windows.exe`.

Restart the app afterwards. "What works here" in the app shows **ffmpeg found**.

## Privacy and security

- The app listens on `127.0.0.1` only. Its local API needs a random token and rejects foreign Host headers.
- Credentials go only to your IPTV server. Logs and CSV files are masked.
- The update check contacts only `api.github.com` / `github.com` for this repository.

## For developers

- `iptv_companion.py`: the app (Python standard library only). `index.html`: the interface.
- Run from source: `python3 iptv_companion.py` (Python 3.8+, standard library only).
- Tests (Playwright + ffmpeg, against a mock Xtream server) are kept outside this repository.
- Releases are built by `.github/workflows/build.yml` (PyInstaller) whenever `VERSION` changes.
