<p align="center">
  <img src="assets/icon.png" width="128" alt="Tele2Drive icon">
</p>

<h1 align="center">Tele2Drive</h1>

<p align="center">
  <b>Turn Telegram into an unlimited drive on Windows.</b><br>
  A drive letter in File Explorer (e.g. <code>T:</code>) with everything stored in a private channel of your own Telegram account.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.16.0%20beta-2AABEE?style=for-the-badge" alt="Version 0.16.0 beta">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-2B2B2B?style=for-the-badge&logo=windows" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/UI-English-3DFF9A?style=for-the-badge" alt="English UI">
</p>

> [!IMPORTANT]
> **This is an unofficial English fork.** Tele2Drive is a modified copy of
> [Xerife TeleDisco](https://github.com/XerifeTech-code/xerife-teledisco) by **Xerife Tech**,
> translated to English and rebranded. All credit for the original program goes to Xerife Tech.
> This fork is not affiliated with Xerife Tech or with Telegram.

> [!WARNING]
> **Beta: test it with files you can afford to lose.** The program may still have bugs nobody has
> found yet. Do not put family photos, personal documents or the only copy of anything in here.
> Keep anything irreplaceable somewhere else too.

---

## What it is

Tele2Drive mounts Telegram as a **disk drive** on Windows. After signing in, a drive letter
appears in File Explorer, just like a USB stick: you copy, open, rename and delete files normally.
Behind the scenes each file becomes a message in a private channel named **Tele2Drive**, created
automatically in your own account.

Telegram does not limit how much you store in total, only the size of a single file (2 GB).
Tele2Drive splits larger files into parts automatically, so from your side it is **unlimited
space with no file-size limit**.

## Download

| File | What it is |
|---|---|
| [**Tele2Drive-Rust-Public.zip**](../../releases/latest/download/Tele2Drive-Rust-Public.zip) | Rust edition, public build (recommended): `Tele2Drive-Public-Portable.exe` with `vendor\` (rclone, WinFsp). Extract the folder and run the .exe |
| [**Tele2Drive-Public-Portable.exe**](../../releases/latest/download/Tele2Drive-Public-Portable.exe) | Rust edition exe alone (no Electron). Put `vendor\rclone.exe` and `vendor\winfsp.msi` next to it or in `Tele2Drive-dados\vendor\`. Keeps data in the `Tele2Drive-dados` folder next to the .exe |

Both builds ship **without a Telegram app key**: on first run you paste your own `api_id`/`api_hash`
from [my.telegram.org](https://my.telegram.org) (*API development tools*) — see
[Telegram app key](#telegram-app-key-api_id--api_hash) below.

Requirements: Windows 10 or 11 (64-bit) and a Telegram account. If Windows shows "Windows protected
your PC", click **More info › Run anyway** (the program has no paid code-signing certificate).

## Features

- **Easy sign-in:** QR code (default) or phone number, with two-step verification support.
- **Saved login:** signs in by itself on start and after a reboot; without internet it keeps
  retrying instead of losing the session.
- **Drive in File Explorer:** drive letter of your choice, mounted automatically.
- **Direct upload, no filling up C:** files copied to the drive go straight to Telegram with no
  temporary copy and no disk cache. It can be slower, but it uses no local space. If you prefer
  the fast copy (and direct editing of files), turn on **Options › Cache on disk** and pick the
  cache size and folder, including on another disk.
- **Optional encryption:** enable it in Options and every file is encrypted on your PC
  (AES-256-GCM, authenticated) before it goes to Telegram. Only a scrambled file with a random
  name remains there — nobody can open it, not even Telegram itself. It only opens through
  Tele2Drive, with your account and your password. Files encrypted by older versions (AES-256-CTR)
  still open normally. Off by default.
- **Custom drive name:** choose what File Explorer calls the drive, under **Options**.
- **Theme customization (Rust edition):** pick a preset accent color or a custom color under **Options › Appearance**.
  Buttons, highlights and the app icon (window, taskbar and title bar) change to match it, with a
  live preview before you save.
- **Humanized sending (on by default):** upload parts and file messages get small random pauses
  and respect Telegram's flood waits. Large copies take a bit longer, but the account and app key
  stay safe. Choose the pace in **Options** (Cautious, Balanced or Fast).
- **Multiple accounts (optional, safer speed-up):** connect up to 20 Telegram accounts (the main
  account counts as one). Tele2Drive adds every extra account to your private channel and shares
  the uploads between them: uploads take turns between the accounts and every account keeps the
  Balanced pace. Every account stays slow and safe while large copies finish faster. Large files are sent
  as part messages by different accounts; a temporary copy is kept in the cache folder while they
  send and deleted when the upload finishes. No other phone number? Tele2Drive can create helper
  accounts for you: it asks @BotFather for Telegram bots (no phone number needed), adds them to
  the channel and uses them like any extra account (@BotFather usually allows only 5 new bots in
  24 hours; bots you already made can be added again with **Find and add existing helper bots**).
  Rust edition only, in **Options → Multiple accounts**.
- **Sync schedule:** every 5 minutes up to once a day, or daily at a time you choose.
- **Files of any size:** split into parts of up to 2 GB without you noticing.
- **Move, rename and copy without re-uploading anything:** only the index changes.
- **Import what is already in Telegram:** pull files from Saved Messages, groups and channels,
  organised into Photos, Videos, Music, Documents, Programs, Archives and Other. Imported files
  are referenced from their original message and use no extra Telegram space (the full history is
  scanned and failed messages are retried). They stay in the drive only while the original message
  remains in its chat.
- **Folders = private channels:** each folder created on the drive becomes a private channel, and
  each private channel created on your phone becomes a folder. Works both ways, renaming included.
- **Several computers:** sign in with the same account on another PC and the drive looks the same;
  changes are merged instead of one PC overwriting the other.
- **Fast icons and thumbnails:** a load cache (size of your choice, from off up to 10 GB) plus
  background pre-loading of thumbnails for photos, videos, PDFs, documents and program icons.
- **Closing the window:** closing the app unmounts the drive and stops background uploads and
  sync. Start it again to mount the drive.
- **Configurable update source and one-click update (Rust edition):** in **Options** you can enter any GitHub
  repository link (for example `https://github.com/owner/repo`) to use its releases instead of the
  default `Artleboss2/Tele2Drive`. The app checks that repository once an hour (or on demand) and
  shows a banner when a newer version exists. **Download** fetches the release exe, verifies its
  SHA-256 digest from the GitHub API, replaces the running app in place, restarts it, and deletes
  the old version files so only one version stays installed. The repository's latest release must
  include the `Tele2Drive-Public-Portable.exe` asset with a SHA-256 digest (GitHub adds the digest
  to uploaded assets automatically).
- **Log file** (`registro.log` inside the data folder) for troubleshooting.

## How it works

```
Windows Explorer ──► T: (WinFsp + rclone; direct upload, no disk cache)
                          │ WebDAV on 127.0.0.1 (random port + token)
                          ▼
                 built-in server (src/webdav.js)
                   │ index: folders/files → messages   (src/index-store.js)
                   ▼
                 Telegram — private channel "Tele2Drive"   (src/telegram.js, GramJS/MTProto)
```

- Every file becomes a message (document) in the private channel; anything above 1.9 GB is split
  into parts.
- **Streaming upload:** the bytes Windows copies are sent to Telegram in 512 KB chunks, with no
  temporary file. With **Humanized sending** on, the chunks and the file messages are spaced out
  with small random pauses (fewer chunks in parallel, a cooldown between files), and a split part
  stays under Telegram's 2 GB / 4,000-part limit. A file only enters the index after Telegram
  confirms it.
- **Encryption (optional):** AES-256-GCM per file in authenticated 1 MiB chunks with a random
  master key. The index only holds that key "wrapped" by your password (scrypt + AES-256-GCM); on
  the PC it is protected by Windows (DPAPI). Any slice (video, thumbnail) opens without downloading
  the whole file. Files from older versions using AES-256-CTR remain readable. When encryption is
  on, index snapshots in Telegram are encrypted and authenticated too, and failed verification
  never falls back to plaintext.
- The **index** lives in `dados\indice.json` and also in the channel (a pinned message). On a new
  PC the app finds the channel and restores the index; with two PCs the indexes are merged
  three-way. Only verified snapshots are restored, older ones are pruned after confirmed uploads,
  and overwritten file parts are deleted only after the new backup is confirmed and a grace period
  ends (or retried later if you are offline).
- Reads happen on demand: opening a video does not download the whole file. For icons and
  thumbnails only the start of the file is read (and the icon section of `.exe` files).
- The local server only accepts connections from `127.0.0.1` with a token regenerated on every
  mount.

## Telegram app key (api_id / api_hash)

Tele2Drive talks to the **official Telegram API** through [GramJS](https://github.com/gram-js/gramjs),
the same public API Telegram offers to developers who build their own clients. To use it, an
application has to be registered at [my.telegram.org](https://my.telegram.org) (*API development
tools*), which hands out two values:

| Value | What it is |
|---|---|
| `api_id` | number that identifies the application to Telegram |
| `api_hash` | secret code that goes with the `api_id` |

There are two ways to supply a key:

1. **Built in** — `src/chave-api.dat` is baked into the build, so whoever installs it only has to
   sign in. This is how the personal build works.
2. **Your own** — *Options › Telegram app key › Use my own api_id and api_hash*. The **public**
   build ships without a key, so it opens on this form. The hash is stored in `config.json`
   encrypted with Windows DPAPI and is never shown again after saving. Changing the key signs the
   user out, because the session belongs to the old `api_id`.

**Why the key is not in this repository:** the API terms require every developer to keep their
`api_hash` secret. If it were public, anyone could use it in other programs, and abuse could get
the key blocked. `src/chave-api.dat` is therefore gitignored, and so is `.apikey.txt`. If you build
from source, register your own application and write your key:

```bash
node build/definir-chave.js <api_id> <api_hash>
```

Never use the keys of official Telegram clients (Android, iPhone, Desktop): it is against the terms
and can get accounts blocked.

> Tele2Drive uses the official API but is not made by or affiliated with Telegram.

## FAQ

**Is it official? Is it safe for my account?** It uses the official Telegram API with its own key,
registered at Telegram's developer portal. It is not a Telegram app, but it connects the way
Telegram allows and documents.

**Is it free?** Yes. The space comes from your own Telegram account, which is free. No Premium
needed.

**Can anyone else see my files?** No. They live in private channels of your account with no public
link. The program has no server of its own.

**If I uninstall it, do I lose my files?** No. Everything stays in your Telegram; install it again,
sign in with the same account and the drive comes back.

**What is it not good for?** Files that change all the time (databases, an installed game). Use it
to store and read: photos, videos, documents, installers, courses and backups.

**Why did copying get slower?** Since 0.10 the copy goes **straight** to Telegram without passing
through a cache on C:. The Windows progress bar shows the real upload speed. If you prefer the fast
copy, choose **Options › Cache on disk**.

**What if I forget the encryption password?** Encrypted files cannot be recovered by anyone.
That is why it is optional and off by default. Write the password down somewhere safe.

**Is WinFsp required?** It ships with the installer. Without it the app falls back to the native
Windows mode, limited to 50 MB per file.

## Build from source

Requires **Node.js 20+** and Windows.

```bash
git clone https://github.com/dimzfrantic/tele2drive.git
cd tele2drive
npm install
```

1. **Telegram app key:** create an app at [my.telegram.org](https://my.telegram.org) → *API
   development tools* and store your `api_id`/`api_hash` (written encrypted to
   `src/chave-api.dat`, which is not in the repository):
   ```bash
   node build/definir-chave.js <api_id> <api_hash>
   ```
2. **Support binaries** in `vendor/` (not in the repository, they are binaries):
   - `vendor/rclone.exe` — [rclone for Windows 64-bit](https://rclone.org/downloads/) (MIT)
   - `vendor/winfsp.msi` — [WinFsp 2.x](https://github.com/winfsp/winfsp/releases) (GPLv3 with
     FLOSS exception)
3. Run and build:
   - `rodar.bat` — open in development mode
   - `npm test` — test suites (the real drive test needs WinFsp installed)
   - `npm run dist:personal` — installer + portable into `dist\` (app key embedded)
   - `npm run dist:public` — installer + portable into `dist-public\` (no app key; the user enters
     their own)
   - `npm run dist` — both

Helper scripts:

| Command | What it does |
|---|---|
| `node build/verify-asar.js [--public]` | checks a packaged bundle: English UI, categories, key present (personal) or absent (public) |
| `node build/check-wiring.js` | every element id used by the renderer exists in the HTML |
| `node build/verify-login-flow.js` | drives the login screen in Electron |
| `npm run clean` | removes electron-builder/NSIS staging left in `%TEMP%` (`-- --all` also removes `dist\win-unpacked`) |
| `python3 build/gerar-icone-tele2drive.py` | regenerates `assets/icon.png` and `assets/icon.ico` |

Build notes, the differences against upstream and the known limitations are in
[PROJECT-NOTES.md](PROJECT-NOTES.md).

### Rust edition (light build, no Electron)

The app also ships as a native Rust program (`rust/`) that keeps the **same UI**
(`renderer/index.html`, `style.css`, `app.js` are shared by both editions and talk to the Rust core
through a small `window.api` bridge). It uses one native WebView2 window instead of Electron, so
it needs much less memory and disk space.

Requires **Rust 1.80+** (MSVC toolchain on Windows) and the same two files in `vendor/`
(`rclone.exe`, `winfsp.msi`).

```bash
cd rust
cargo build --release --features public
```

`--features public` builds the public variant shipped in the releases (the "Change app key" button);
without it the app uses the personal variant. On Windows the exe icon is embedded at build time
with the Windows SDK resource compiler (`rc.exe`, found on `PATH` or in the newest Windows Kits 10
folder); without it the build still works but the exe keeps the default icon. The binary is
`rust/target/release/tele2drive.exe`. Put it next to `vendor\rclone.exe` and
`vendor\winfsp.msi`; data (config, session, index, cache) is stored in `Tele2Drive-dados` next to
the exe, like the portable Electron build. Set `T2D_DATA_DIR` to use another data folder.

It can reuse the `Tele2Drive-dados` folder of the Electron version: settings, the Telegram app key
and the encryption key are read (Windows DPAPI / Electron `safeStorage` format). The login session
has its own DPAPI-encrypted format, so sign in again once (QR code or phone code). Conversation sync
imports media by reference (no copy or re-upload) and scans full chat history; folder=channel
management and the icon pre-loader are reduced in this version. The drive, encryption, humanized
sending, index backup, mount and updates are ported.

The Rust edition also has an optional **account pool** (**Options → Multiple accounts**). You can
connect up to 20 Telegram accounts in total (the main account counts as one). Every extra account
signs in with its own session file in `Tele2Drive-dados\accounts\` and is added to the private
channel as an admin that can only post. Uploads rotate between the accounts, and files larger than
8 MB are split into part messages sent at the same time by different accounts. Each account keeps
its own Balanced pace (60–160 ms between parts, 4–9 s between files), so no account goes faster
than the safe pace while the copy as a whole is faster. During a
pool upload a temporary copy of the file is kept in the cache folder (`Tele2Drive-dados\temp\` by
default) and deleted when the upload ends; if that folder does not have enough free space, one
account streams the file normally. If a pool account fails, the file is sent again with the main
account.

No phone number is needed for helper accounts: the main account asks @BotFather for new bots
(Telegram allows 20 bots per account; @BotFather usually allows only 5 new bots in 24 hours and
then asks to wait 24 hours), adds each bot to the channel as an admin that can only post
(Telegram does not let bots join channels as members), signs the bot in with its token and saves
its session in `Tele2Drive-dados\accounts\` like any other pool account. Helper bots that already
exist in @BotFather can be added again with **Find and add existing helper bots**, without
creating new bots (for example after an earlier try, or while @BotFather asks to wait). A helper
bot gets its own Balanced pace and upload limit, exactly like an account added with a phone
number. Sessions are saved atomically and a backup copy
(`session.json.bak`, and the same for pool accounts) is used automatically if the main file is
missing or damaged, and saved accounts are rechecked directly by their saved user id and hash on
every start.

## Project structure

| Folder / file | What it is |
|---|---|
| `main.js`, `preload.js` | Electron main process and the safe bridge to the UI |
| `rust/` | native Rust edition: window + `window.api` bridge (`src/main.rs`), Telegram, WebDAV server, mounter, index, encryption, pacing |
| `renderer/` | interface (HTML, CSS, JS) — shared unchanged by both editions |
| `src/engine.js` | ties everything together: login, index, server, mount, sync |
| `src/telegram.js`, `src/flood-wait.js`, `src/humanize.js` | Telegram connection (GramJS), chunked upload/download, flood-wait handling, humanized sending pace, preview cache |
| `src/webdav.js` | local WebDAV server the drive talks to |
| `src/index-store.js` | index of folders and files |
| `src/mount.js`, `src/autostart.js` | mounting with rclone + WinFsp (or `net use`), Start with Windows entry |
| `src/sync.js`, `src/pastas.js` | conversation sync and folders = private channels |
| `src/previas.js`, `src/miniaturas.js` | load cache and icon/thumbnail pre-loader |
| `src/cifra.js` | optional file encryption (password key vault, AES-256) |
| `src/chave-api.js` | reads/writes the embedded Telegram app key |
| `test/` | automated tests (`npm test`) |
| `build/` | icon generator, installer script (WinFsp), key writer, verification helpers |

Important code rule: never use `fs.*Sync` on drive letters inside the main process. It serves the
drive's files itself, and a synchronous call freezes everything. Use `fs.promises`.

## Security and privacy

- **Everyone uses their own account.** Channel, index and session stay on the machine and account
  of whoever is using it.
- **Sessions encrypted by Windows** (DPAPI): `session.json`, the helper account sessions in
  `accounts\`, and their backup copies are encrypted for your Windows user. Old plaintext
  session files are converted on first load. Lost the PC? End the session on your phone under
  Settings › Devices.
- **Optional file encryption** with your own password: not even Telegram can open the contents.
  New uploads use authenticated AES-256-GCM; index snapshots in Telegram are encrypted when
  encryption is on; deleted file parts are removed from the channel only after a verified backup.
- **Local data and caches:** saved logins are encrypted with Windows DPAPI; decrypted previews
  are encrypted at rest and cleared on sign out or when you turn previews off; temporary upload
  files are removed on sign out, on shutdown and on the next start. With **Cache on disk** (or
  rclone's VFS cache) files waiting to upload or opened for editing are stored unencrypted in the
  cache folder on this PC — keep that folder protected and clear it when you sign out.
- **Config safety:** `config.json` is saved atomically with a backup copy. A damaged config is
  preserved as `config.json.corrupt-*` and restored from the backup instead of silently resetting;
  if saving fails the app tells you instead of pretending it worked.
- **The program never asks for your account password**, only the Telegram code or the two-step
  password if you have one.
- **No telemetry**, no third-party server in the middle: your PC talks straight to Telegram.
- **No secrets in Git:** tests build fake credentials at run time. Enable the local pre-commit
  guard once with `git config core.hooksPath .githooks`; CI also runs `node build/check-secrets.js`
  on every push. If a real token leaks, revoke it with the provider first; deleting it from the
  code is not enough.
- **Beta:** Tele2Drive is still being tested. Do not use it as the only place for important files.
  Telegram was not designed as a backup service either: keep a copy of anything irreplaceable in
  more than one place.

## License and credits

Free to use personally and at work; see [LICENSE](LICENSE) (English) and the original
[LICENCA.txt](LICENCA.txt) (Portuguese, authoritative). Not affiliated with Telegram.

Original program **Xerife TeleDisco** © 2026 **Xerife Tech** ·
[youtube.com/@xerifetech](https://www.youtube.com/@xerifetech) ·
[github.com/XerifeTech-code/xerife-teledisco](https://github.com/XerifeTech-code/xerife-teledisco)

English fork and rebrand: **dimzfrantic**.

Built with [Electron](https://www.electronjs.org/), [GramJS](https://github.com/gram-js/gramjs)
(MIT), [rclone](https://rclone.org/) (MIT) and [WinFsp](https://winfsp.dev/) (GPLv3 with FLOSS
exception; see `vendor/LICENSE-winfsp.txt`).
