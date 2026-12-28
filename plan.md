# Tele2Drive — Plan to 1.0

**Status:** plan after **v0.15.0 beta** · **Target:** **v1.0.0**, signed and out of beta
**North star:** a file that Tele2Drive says is saved can always be opened again. No silent loss. No silent overwrite. No hidden delete.

> This is a living plan. Dates are targets, not promises. A version ships only when its gate is green.
> 1.0 cannot protect against Telegram deleting the channel or account, or against a lost encryption
> password. Those limits are written in [What 1.0 promises](#12-what-10-promises-and-what-it-does-not-promise).

**Fixed defaults used across this plan:** Trash = 30 days · Versions = last 5 within 30 days · Remote
index snapshots = last 10 verified · Full hash check = background after save (strict immediate
check is an option) · Accounts = 20 total max · Tombstones = expire 30 days after the last reference.

**Jump to:** [Now](#1-where-we-are-now-v0150) · [Safety](#2-what-no-files-get-lost-means) · [Roadmap](#3-roadmap-at-a-glance) · [Phases](#4-phase-details-and-acceptance-gates) · [Features](#5-new-feature-catalog) · [Speed](#6-speed-plan-measure-then-cut-overhead) · [UI](#7-what-it-looks-like-in-the-app) · [Rules](#8-engineering-rules-for-this-work) · [Scoreboard](#9-beta-exit-scoreboard) · [Risks](#10-risks-and-mitigations) · [Next tasks](#11-first-10-tasks-start-here-week-1) · [Limits](#12-what-10-promises-and-what-it-does-not-promise)

---

## 1. Where we are now (v0.15.0)

### What already works

| Area | Today |
|---|---|
| Drive | Rust app, WebView2 UI, `T:` drive through rclone + WinFsp, direct or disk-cache upload |
| Storage | Files split into parts, optional AES-256-CTR encryption, index in `indice.json` and in the channel |
| Accounts | Main account + up to 19 extras. Helper bots can be created or recovered from @BotFather |
| Real setup tested | 6 of 20 accounts connected (main + 5 helper bots), 25 MB pool upload verified |
| Other | Thumbnails, preview cache, sync from chats, folders as channels, update notice |

### What the real library and logs show

Snapshot: **28 Dec 2026**. These numbers come from one real v0.15.0 data folder and its log history.
The app is live, so log counts can move. The log mixes older Electron runs and Rust runs. These are
not benchmark results; they show where the risk and the slow paths are.

| Signal | Value | What it tells us |
|---|---:|---|
| Files / size in the index | 1,934 files · 2.1 GB | A normal library, not a stress test yet |
| Index parts | 1,927 parts | Large files use several parts |
| Zero-byte files | 10 with no parts | Empty files have no clean record yet |
| Tombstones | 2,040 | More tombstones than live files; the index will keep growing |
| Index size on disk | ~685 KB | Every change writes the whole file twice |
| rclone `WriteFileHandle` errors | 2,000+ in log history | Explorer copy/overwrite patterns hit errors in direct mode |
| rclone `ReadFileHandle.Read` errors | 200+ in log history | Failed reads trigger 20 low-level retries |
| Long FloodWait errors | 728–2,586 s across the log history | Telegram can block an operation for up to ~43 minutes |
| Rust unit tests | 6 | No CI. No tests for merge, atomic writes, retry, or WebDAV |
| README badge | `0.11.1 beta` | Docs already lag behind the app |

### Why we are still in beta

1. **One mistake can still lose data.** Deletes remove Telegram messages at once. Overwriting a file
   waits only 120 s before old parts are deleted. There is no Trash and no version history.
2. **The index has single points of failure.** Local saves are `write temp → rename` without `fsync`
   or a rolling snapshot. The channel keeps only the newest index copy, then deletes the old one.
3. **A read error can remove a file from the index.** On a "not found" answer, the read path removes
   the node from the index and can delete its other parts. One wrong answer is enough to hide a file.
4. **Sync conflicts lose one side.** Two PCs editing the same path keep the newer `mtime`; the other
   change is overwritten.
5. **Flood waits and revoked sessions are not handled as a queue.** `flood_seconds()` returns 0 for
   any error text that says `A wait of N seconds is required` without the word `FLOOD`. A failed
   upload fails the whole request. Read errors show raw RPC text.
6. **Direct mode is not reliable for normal Explorer patterns.** rclone logs truncate/seek errors for
   copy, overwrite and self-copy (copying a data folder into the drive). We filter some of these lines
   out of the log, but filtering a message does not fix the operation.
7. **Speed is limited by design in three places.** Pool uploads need a full temporary copy. Each
   1 MB read looks up the message again. Every index change writes the whole JSON once in
   `changed()`, then again after the 400 ms debounce, and after 30 s uploads the whole JSON to Telegram.
8. **Release trust is missing.** No code signing, no signed update, no CI, stale version badge, and
   beta warnings still in the UI.

---

## 2. What "no files get lost" means

### The promise we will test

> For every file Tele2Drive reports as **Saved**: Telegram confirmed all its parts with the right
> sizes, a plaintext SHA-256 is recorded, and a durable journal row plus local snapshot lets this PC
> or a recovery run finish or roll back the save. After the full read-back check passes, the file is
> **Verified** and the channel keeps the last 10 verified index snapshots. The file can then be
> restored after a crash, network cut, FloodWait, revoked helper, corrupted local file, or wrong click.

- **Saved** (`201 Created`): Telegram part count and sizes match the local bytes, the journal row is
  committed, and the local snapshot is on disk.
- **Verified**: the read-back SHA-256 matches (strict mode waits for this before `201`).
- **Remote-synced**: the remote index snapshot that lists the file is stored and read back.

A delete must mean **moved to Trash**, not "removed from Telegram". An overwrite keeps the old
version active and in Versions until the new file is Saved.

### Safety architecture

```mermaid
flowchart LR
    U["Windows Explorer<br/>T: drive"] --> R["rclone + WinFsp"]
    R --> W["Local WebDAV server<br/>127.0.0.1, token"]
    W --> J["Upload journal<br/>intent, hash, parts"]
    W --> I["Index store<br/>atomic write + rollback snapshots"]
    J --> Q["Transfer scheduler<br/>queue, per-account gates"]
    Q --> M["Main account"]
    Q --> H["Helper bots / extra accounts"]
    M --> T["Private Telegram channel"]
    H --> T
    I --> HX["Remote index history<br/>last 10 snapshots + checksum"]
    HX --> T
    W --> TR["Trash + versions<br/>30 days"]
    TR --> I
    T --> HC["Health Check and Repair"]
    HX --> HC
    HC --> I
```

### Write path we will build

```mermaid
sequenceDiagram
    participant E as Explorer
    participant D as Tele2Drive
    participant T as Telegram
    participant I as Journal + index
    E->>D: copy file
    D->>D: journal intent + stream SHA-256
    D->>T: upload parts (resumable)
    T-->>D: message ids + sizes
    D->>D: quick check: parts, sizes, local bytes
    D->>I: committed journal row + local snapshot
    D-->>E: 201 Created (Saved)
    D->>T: background read-back SHA-256
    D->>I: Verified marker, then remote snapshot vN
    Note over D,I: Crash before Saved = journal replay or rollback.<br/>A failed background check = Needs repair, overwritten old version stays available.
```

### Failure matrix

| Failure | Today | After the safety work |
|---|---|---|
| App killed during upload | Partial messages can stay; file is not in index | Journal replay finds the upload; verify, resume, or clean orphan parts |
| App killed after index change | Debounced save may not have run | Change waits in journal; startup rebuilds the last committed state |
| `indice.json` corrupt or missing | No dedicated `.bak`; fallback is `indice-base.json`, written in place | Last known good snapshot + 3 rolling local copies + checksum |
| New index uploaded, old deleted | One copy only, no history | Keep last 10 verified remote snapshots; verify new one before pruning old |
| Wrong click on Delete | Messages deleted immediately | Move to Trash for 30 days; restore in one click; purge needs a second step |
| Overwrite with bad upload | Old parts deleted after 120 s | Old version stays active and enters Versions; delete only after the new file is Saved |
| Same path edited on two PCs | Newer `mtime` wins; other change lost | Conflict copy on both sides + Versions entry; no silent winner |
| "Not found" read error | Node removed from index; other parts deleted | Mark unhealthy, retry, run verify; never auto-delete on one answer |
| Revoked main session | Raw RPC error until user signs in again | Typed error, pause reads, guided sign-in, resume queued work |
| Revoked helper bot | Worker leaves rotation; current file falls back | Drain in-flight slice, retry with another account, keep file in queue |
| Telegram FloodWait | Can fail if parser misses text | Parse all forms, pause only that account/operation, keep queue alive |
| Empty 0-byte file | 10 nodes with zero parts exist | First-class empty-file record, no fake LOCK placeholders |
| User signs out | Local index and encryption key removed at once | Confirm dialog + local encrypted recovery snapshot; remote data stays |

### Upload and Trash states

```mermaid
stateDiagram-v2
    [*] --> Receiving
    Receiving --> Spooled: bytes received + SHA-256
    Spooled --> Uploading: send parts
    Uploading --> RetryWait: network / 420 / timeout
    RetryWait --> Uploading: gate opens, resume missing parts
    Uploading --> Aborted: user cancel / fatal error
    Uploading --> Committed: quick check + journal + local snapshot
    Committed --> Verified: background read-back hash match
    Committed --> NeedsRepair: size or hash mismatch
    Verified --> NeedsRepair: later check fails
    NeedsRepair --> Verified: repair succeeds
    Verified --> RemoteSynced: remote snapshot read back
    Aborted --> [*]: clean unreferenced parts
```

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> OldVersion: overwrite committed
    OldVersion --> Active: restore version
    Active --> Trashed: delete
    Trashed --> Active: restore
    OldVersion --> Purged: retention ends
    Trashed --> Purged: 30 days + purge job
    Purged --> [*]
```

---

## 3. Roadmap at a glance

**Ten weeks, four releases, one gate.** Feature work stops at RC. If a gate is red, the date moves,
not the gate. **Cut-first list if time slips:** Search, scheduled verification, pool panel extras.
Safety, verification, recovery kit, and signing are never cut.

| Release | Theme | Main outcome | Exit gate |
|---|---|---|---|
| **v0.16** | Safety net | Tests, CI, crash-safe writes, FloodWait fix, rclone fix, benchmark baseline | All new checks run locally and in CI; 50-file Explorer copy matrix has 0 rclone write errors |
| **v0.17** | Never lose a file | Journal, verified commits, remote index history, Trash, Versions, conflict copies, Repair | Fault matrix passes; every committed test file restores |
| **v0.18** | Faster by design | Streaming pool upload, resumable queue, adaptive pacing, read-ahead, compact index | Measured speed gains on the benchmark matrix; no extra FloodWaits |
| **v0.19 RC** | Trust and polish | Health Center UI, Trash/Versions UI, search, recovery kit, signed updates, docs | No new features after this tag; only fixes |
| **v1.0.0** | Stable | Signed release, migration proof, soak test, beta warnings removed | Every beta-exit gate is green |

```mermaid
gantt
    title Roadmap after v0.15.0 (target, ships on gates)
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section Safety
    v0.16 Safety net and baseline      :a1, 2026-12-29, 7d
    v0.17 No-loss core                 :a2, after a1, 14d
    section Speed
    v0.18 Faster transfers             :b1, after a2, 14d
    section Trust
    v0.19 RC, UI and signing           :c1, after b1, 14d
    section Stable
    Soak, migration and v1.0.0 gate    :c2, after c1, 21d
```

---

## 4. Phase details and acceptance gates

### v0.16 — Safety net (Week 1)

**Goal:** make the current app testable, quiet the known error sources, and record a real speed
baseline before changing the fast paths.

**Build:** work through the ordered Week 1 checklist in §11. It covers CI, tests, atomic writes,
FloodWait, typed errors, rclone direct mode, benchmark baseline, and code-signing setup.

**Gate v0.16**
- CI green on Windows.
- Rust tests: 6 → at least 25 meaningful tests.
- Simulated FloodWait text pauses and retries; no upload failure from a 420 text.
- Copy matrix (50 files: small, 9 MB, 100 MB, existing target, read-only target): no rclone
  `WriteFileHandle`/`ReadFileHandle` errors left unexplained.
- Baseline recorded for every workload in the benchmark matrix (§6).

### v0.17 — Never lose a file (Weeks 2–3)

**Goal:** every committed file is recoverable; every delete is reversible; multi-PC edits cannot
silently overwrite each other.

**Build**
- `Upload journal`: append intent before reading bytes; states `receiving`, `uploading`, `committed`,
  `verified`, `needs_repair`, `aborted`; startup recovery replays or rolls back. Keep the row until
  the remote snapshot that lists the file is confirmed.
- File manifest: SHA-256 of plaintext, size, part list, encrypted flag/IV, schema version. Store a
  hash for every part range so a repair can find which part is wrong.
- Verification: quick check before `201` (Telegram size + part count + local byte count), committed
  journal + local snapshot = **Saved**. Then a background full read-back SHA-256 (default, idle
  priority; strict immediate mode in Options) = **Verified**. A mismatch marks `Needs repair` and
  never stays silently active.
- Remote index history: snapshots named with schema + revision + checksum; keep the last 10; pin
  latest; read back and parse the new snapshot before pruning old ones; manifest message with the
  list. If the local index is lost, restore the newest valid snapshot, not just the newest message
  named `indice.json`.
- Trash: `meta.trash` (or `trash.json` with the same journal rules). Delete hides the node, keeps
  Telegram messages for 30 days. Restore returns it to the original path (or a free path). Purge
  only after 30 days and only in a separate job. UI: Trash tab with Restore, Delete forever, Empty.
- Versions: on overwrite, keep the last 5 previous versions within 30 days. Restore creates the
  old content at a chosen path, or replaces `Active` after commit.
- Conflict copies: on three-way merge, if both PCs changed the same path and the winning change is
  not identical, write the loser as `name (conflict PC-YYYY-MM-DD HHMMSS).ext`. Never delete parts
  referenced by a conflict copy.
- Missing-media rule: a "not found" from Telegram no longer deletes an index node. Mark it, retry
  once, then run `Health Check` in read-only mode. Auto-repair needs explicit user action.
- Health Check + Repair:
  - index invariants: missing parent, duplicate path, zero-byte-with-no-marker, part overlap/size
    sum, tombstone age, dangling metadata;
  - Telegram checks: batch-fetch part messages, compare document size, detect missing/forbidden;
  - channel scan: find file messages that are not in the index (orphans), match by caption/path/hash,
    offer Relink;
  - output: a report with counts and safe fixes; export before any repair;
  - headless entry point `tele2drive.exe --check --json` for CI, repair tests, and parity with the UI.
- 0-byte files: explicit empty-file node (no Telegram part needed), and remove the LOCK placeholder
  hack that creates zero-part nodes.
- Safe logout: second confirmation; keep an encrypted local recovery snapshot unless the user ticks
  "Erase local data".

**Gate v0.17**
- Fault matrix (kill at 10 checkpoints, full disk, corrupt index/config, network cut, 420, revoked
  main, revoked helper, two-PC edit) passes with zero silent loss.
- 100% of committed files in the test channel pass quick verify; background deep verify reports
  100% match.
- Delete → Trash → restore round-trip passes for file, folder, overwrite, move-overwrite.
- Corrupt `indice.json`, config, and remote latest snapshot each restore to the expected file list.
- 0 nodes without parts except marked empty files.
- Rust tests: at least 45.

### v0.18 — Faster by design (Weeks 4–5)

**Goal:** faster copies and reads with the same or lower FloodWait risk. Every gain is measured.

**Baseline first, then change one bottleneck at a time**

| Bottleneck today | Change | Metric |
|---|---|---|
| Pool upload >8 MB needs a full temporary copy in cache | Streaming slicer with bounded buffers: read once from WebDAV, feed slices to accounts, backpressure when behind; spool only when resume needs it | Time to commit 100 MB / 2 GB, peak temp disk, peak RAM |
| One account sends one slice at a time; min slice 8 MB | Allow smaller slices when many workers and a large file; keep message count sensible | Throughput 1 vs 3 vs 6 accounts; FloodWaits per account |
| Failed upload restarts the whole file | Resume with the same file id: keep an uploaded-part bitmap, verify existing parts, resend only missing parts | Retry bytes / total bytes; recovery time |
| Whole-file upload fails on first error | Persistent transfer queue in UI: pause, resume, retry, cancel; survives app restart | Queue recovery after kill; user-visible state |
| Each 1 MB read resolves message metadata again | Cache message/document refs per part; read-ahead 4–8 MB; pipeline 512 KB chunks; prefetch only while streaming | Open latency, seek p95, chunks RPCs per MB |
| One global gate can wait 3 h; a 420 text may be missed | Per-account + per-operation gate (upload chunk, send message, index read); token bucket; circuit breaker; pause queue, do not fail requests | 420 handled rate, failed ops from waits, waits per GB |
| Every index edit writes 685 KB JSON twice (`changed()` save + 400 ms debounce), then uploads full JSON | Single writer: remove `save_now()` from `changed()`, coalesce, compact, gzip remote snapshot, prune tombstones safely (TTL + proof no active refs), batch remote backups, delta upload if supported | Index writes per edit, save ms at 1k/10k files, remote backup KB per edit |
| Only ~2 concurrent files from rclone | More concurrent small-file sends across accounts while each account keeps its own message gap | 500 × 1 MB total time; wait count |
| Copy/read log spam and 20 retries on fatal errors | Retry only transient errors; typed failure returned to rclone quickly; one log line per failed file | Log lines per 100 files; retry amplification |

**Speed rules**
- Per-account safety pace is never removed to make a number look better. Accounts stay at or below
  the current safe gaps; extra speed comes from healthy accounts, fewer copies, fewer round trips,
  and fewer wasted retries.
- A wait from Telegram pauses that account and that operation only. Other accounts may continue
  unless the server says the limit is broader (circuit breaker).
- No speed claim goes into README or release notes without a benchmark run attached.

**Gate v0.18**
- Benchmark matrix results published in `docs/benchmarks.md` (hardware, Telegram region, file mix,
  accounts, mode, date).
- Target: 6 healthy accounts vs main alone gives **at least 2×** committed throughput on 100 MB+ and
  on 500 × 1 MB, with **no increase in FloodWaits per account**.
- Target: read seek p95 improves **at least 30%** on a 1 GB file; open time to first byte does not
  regress.
- Index save stays under 50 ms at 10k files on the test PC; remote snapshot bytes per small edit
  drop at least 80% (gzip + batching).
- Retry of an interrupted 1 GB upload sends at most the missing parts, not the whole file.
- Rust tests: at least 55.

### v0.19 — Trust and polish, RC (Weeks 6–7)

**Goal:** the safety and speed work becomes visible and easy to use. Freeze features at this tag.

**Scope:** ship every feature marked `0.19` in §5, plus code signing and the documentation pass.
Duplicate report moves to post-1.0. If time runs out, use the cut-first list in §3.

**Build**
- UI wireframes in §7 become real panels in the shared renderer.
- Recovery kit export: index, file manifest (path → chat/message ids, sizes, SHA-256), encrypted vault
  metadata without secrets, and restore steps. Test import on a clean PC without the old data folder.
- Auto-update verifies signature and SHA-256 before replacing; keeps the previous exe; refuses update
  while an upload or repair is active; resumes the update check on next start.
- Code signing for exe, installer, and update manifest. SmartScreen check on a clean Windows 11 VM.
- Diagnostic export redacts paths/usernames by default and shows a preview list before saving.
- README/docs cleanup: remove the `0.11.1 beta` badge and beta warning; add clear safety limits.

**Gate v0.19**
- Feature freeze. Only bug fixes, tests, and doc fixes after this tag.
- All v0.17 fault tests and v0.18 benchmark tests still pass on RC.
- Health Center counts match `tele2drive.exe --check --json` on the same test library.
- Recovery kit restores a test library on a clean PC without the old data folder.
- Update from a v0.15.0 data folder copy succeeds; rollback to the previous exe opens the same data.
- Clean VM: installer + portable start, mount, copy, read, delete/restore, update signature check.

### v1.0.0 — Stable (Weeks 8–10)

**Goal:** prove the gates on real use, then remove "beta".

**Build and proof**
- 14-day RC soak on at least 3 Windows PCs: daily copies, reads, overwrites, deletes/restores,
  sleep/resume, reboot, at least 250 GB written + read across the run. No silent loss.
- Chaos/fault runs on a copy of a real library: kill process at 25 checkpoints; cut network; fill
  cache disk; lock files; corrupt config/index/base; revoke main and helper sessions; simulate 420
  with long waits; two PCs edit the same path; remove a helper mid-upload.
- Migration dry-run on copies of real v0.15.0 data folders (at least 3: fresh, large, encrypted).
  Migration takes a full local backup first and writes a rollback marker.
- Restore drill from the recovery kit on a clean PC: prove the saved files open without the old
  config or index (the file content still comes from the Telegram channel).
- Security pass: secrets never in logs or diagnostics; DPAPI-only secrets; config backup rules;
  signed binaries; dependency review; installer has no silent admin escalation.
- Release v1.0.0: signed `Tele2Drive-Public-Portable.exe` + `Tele2Drive-Rust-Public.zip`, SHA-256
  sums, release notes with measured speed table, rollback steps, and a short "what 1.0 promises"
  section. Remove beta banners from app and README.

**Gate v1.0.0 (do not ship 1.0 until all are true)**
- [ ] Zero unexplained data loss in fault matrix, soak, and migration.
- [ ] Every committed test file moves Saved → Verified; restore drills (local, Trash, Versions, recovery kit) pass 100%.
- [ ] Trash, Versions, conflict copies, and remote index history work on real accounts.
- [ ] Speed targets met and published, or target revised in writing with data.
- [ ] CI green; Rust tests ≥ 60; Windows 10 and 11 clean-VM install tested.
- [ ] Signed installer/portable and signed update with rollback tested.
- [ ] No open P0/P1 bugs; docs match the app; version badge current; beta warning removed.
- [ ] Known limits documented: channel/account deletion, password loss, Telegram ToS/rate limits.

---

## 5. New feature catalog

Features are grouped by what the user gets, not by code module. "Release" is the target; details can
move if a safety gate needs the time.

| Priority | Feature | User value | Release | Effort |
|---|---|---|---|---:|
| P0 | Trash + Restore (30 days) | Undo delete, empty one folder by mistake, keep messages until sure | 0.17 | M |
| P0 | Versions + conflict copies | Recover an overwritten file; see both sides of a two-PC edit | 0.17 | M |
| P0 | Health Check + Repair | Find missing parts, bad index entries, orphan messages; fix with a preview | 0.17 | L |
| P0 | Verified saves (quick check + SHA-256 + read-back) | Saved means Telegram confirmed the parts; Verified means the bytes match | 0.17 | M |
| P0 | Headless self-check (`--check --json`) | Same health result in UI, tests, and CI | 0.17 | S |
| P0 | Resumable transfer queue | Survive a cut connection, a restart, or a long FloodWait | 0.18 | L |
| P1 | Health Center dashboard | A simple "is my drive healthy?" score with next actions | 0.19 | L |
| P1 | Trash + Versions UI | Restore a file, folder, or old version without touching Telegram | 0.19 | M |
| P1 | Transfer queue UI | Pause, resume, retry, cancel one file; see countdown for a Telegram wait | 0.19 | L |
| P1 | Recovery kit | Export index + manifest + restore steps; recover on a clean PC | 0.19 | M |
| P1 | Search + filters | Find files without browsing 1,000 entries in Explorer | 0.19 | S |
| P1 | Diagnostics export | Ask for help without exposing secrets; faster support | 0.19 | S |
| P1 | Signed auto-update + rollback | Updates reach users safely; failed update does not strand them | 0.19 | L |
| P1 | Pool health panel | See which helper is ready, waiting, or revoked; clear next action | 0.19 | M |
| P1 | Scheduled verification report | Weekly proof that the library still opens | 0.19 | S |
| P2 | Duplicate report | See wasted space; delete duplicates by hand only | post-1.0 | M |
| P2 | Offline copy spool ("upload later") | Copy on a plane/train; bounded disk queue sends later | post-1.0 | L |
| P2 | Single-instance storage (dedupe) | Same file stored once across paths; big space savings | post-1.0 | L |
| P2 | Share links | Send a file link from Telegram; must respect encryption and privacy | post-1.0 | M |
| P2 | Import progress + resume | Large chat import continues after restart, shows per-chat progress | post-1.0 | M |
| P2 | CLI Doctor (`tele2drive-doctor`) | Repair/export index offline when the app cannot start | post-1.0 | M |

**Not planned:** Telegram account credentials, bypassing Telegram limits, background telemetry,
or automatic deletion of "duplicates" without asking.

---

## 6. Speed plan: measure, then cut overhead

### Benchmark matrix

Each cell is run 3 times; report median and worst case. Same machine, same network, same Telegram
region, separate test channel.

| Workload | 1 main | 3 helpers | 5 helpers | Direct | Cache |
|---|---:|---:|---:|---:|---:|
| 100 MB single file | ☐ | ☐ | ☐ | ☐ | ☐ |
| 2 GB single file | ☐ | ☐ | ☐ | ☐ | ☐ |
| 20 × 50 MB files | ☐ | ☐ | ☐ | ☐ | ☐ |
| 500 × 1 MB files | ☐ | ☐ | ☐ | ☐ | ☐ |
| 1,000 tiny files (mixed) | ☐ | ☐ | ☐ | ☐ | ☐ |
| Open + seek in 1 GB file | n/a | n/a | n/a | ☐ | ☐ |
| Index save + remote backup at 10k files | ☐ | n/a | n/a | n/a | n/a |

Record for each run: wall time to `201 Created`, MB/s, time to first progress, p50/p95 file commit
latency, read p95, FloodWait count and total seconds, retries, peak working set, peak temp disk,
CPU %, log lines per 100 files.

**Today's only samples:** the pool sent 25 MB in 3 s and 80.5 MB in 18 s in live tests. One sample
each is not a baseline and will not be quoted as a speed claim.

### Where the time goes today

```mermaid
flowchart LR
    A["Copy to T:"] -->     B["Full temp file<br/>(pool, 8 MB+)"]
    B --> C["Slice into 8 MB+<br/>messages"]
    C --> D["Upload 512 KB parts<br/>with gap + gate"]
    D --> E["SendMedia per slice<br/>global gate per worker"]
    E --> F["Write full JSON twice<br/>per edit (685 KB)"]
    F --> G["After 30 s:<br/>upload full JSON again"]
    G --> H["Delete old index"]
```

### Targets after v0.18

| Area | Target | Proof |
|---|---|---|
| Large-file throughput, 6 accounts vs 1 | ≥ 2× at 100 MB+ | Benchmark matrix |
| Small-file throughput, 6 accounts vs 1 | ≥ 2× on 500 × 1 MB | Benchmark matrix |
| Flood risk | No more FloodWaits per account than 1-account baseline | Log counter in harness |
| Interrupted upload | Resend only missing parts | Induced failure at 50% |
| Read seek p95 (1 GB) | −30% or better | Same file, same PC, before/after |
| Time to first byte | No regression | Same benchmark |
| Index save at 10k files | < 50 ms | Microbenchmark |
| Remote index bytes per small edit | −80% | Snapshot size counter |
| RAM per 2 GB stream | Bounded, no whole-file buffer | Peak working set |
| Temp disk for pool upload | No full-file copy by default | Peak temp folder size |

If a target is not met, it is reported with the measured number and the next hypothesis; it does not
get hidden or replaced by a demo number.

---

## 7. What it looks like in the app

The renderer stays the same HTML/CSS/JS shared by the Rust app. New panels fit the existing settings
style: cards, short text, one primary action.

### Health Center

```text
+--------------------------------------------------------------+
| Drive health                           Last check: 2 min ago  |
|                                                              |
|  [OK] 1,934 files indexed      [OK] 1,933 verified           |
|  [!!] 1 needs repair           [OK] Trash: 4 files (3 days)  |
|  [OK] Index saved to Telegram  [OK] 6 of 6 accounts ready    |
|                                                              |
|  Needs attention                                             |
|  /Photos/2024/trip.mp4 - part 2 did not match its size       |
|  [Check again]  [Repair safely]  [Open folder]               |
|                                                              |
|  [Run full check]  [Export report]       Last backup: 13:16  |
+--------------------------------------------------------------+
```

### Trash and Versions

```text
+--------------------------------------------------------------+
| Trash (30 days)                                     [Empty]  |
|  /Work/report.docx        deleted today      [Restore]       |
|  /Videos/old.mp4          deleted 6 days ago [Restore]       |
|  /Artleboss2/notes.txt    deleted 29 days ago [Restore]      |
|                                                              |
| Versions - /Work/report.docx                                 |
|  Today 13:16   2.1 MB   current      [Restore a copy]        |
|  Yesterday     1.8 MB   previous     [Restore] [Delete]      |
|  3 Dec         1.7 MB   previous     [Restore] [Delete]      |
+--------------------------------------------------------------+
```

### Transfer queue

```text
+--------------------------------------------------------------+
| Transfers                                  [Pause all]       |
|  Uploading  vacation/IMG_2041.MOV   42%   helper 3   18 MB/s |
|  Waiting    backup/disk.zip         waiting 00:12 (Telegram) |
|  Queued     docs/plan.pdf           0%    next           [x] |
|  Failed     ISO/win.iso             73%   [Retry] [Details]  |
|                                                              |
|  Completed today: 128 files   Verified: 128   Failed: 1      |
+--------------------------------------------------------------+
```

### Pool panel (clarified)

- Each helper row: name, `@bot`, `Ready`, `Waiting 00:12`, `Needs sign-in`, or `Removed`.
- Add account: phone login or "Find and add existing helper bots".
- Bot creation: shows the @BotFather limit ("5 new bots per 24 hours; up to 20 accounts total") and
  a live cooldown timer instead of a dead-end error.

---

## 8. Engineering rules for this work

1. **No big rewrite.** Keep the Rust core and shared renderer. Add modules around the hot spots:
   `journal`, `verify`, `trash`, `health`, `transfer_queue`, `atomic`. Move logic out of the large
   `engine.rs`, `webdav.rs`, `pool.rs`, and `telegram.rs` files only where tests need it.
2. **State format is versioned.** Next index format gets `"version": 2`. Readers accept v1 and v2.
   Migration copies the old index to a dated backup first. A failed migration rolls back, never
   starts with half-migrated state.
3. **Write ordering:** journal append → upload parts → quick check → committed journal + local
   snapshot → `201 Created` (Saved) → background read-back SHA-256 → Verified + remote snapshot read
   back. Clean old parts only after the new file is Saved and its version retention ends. Keep the
   journal row until its remote snapshot is confirmed, so a crash at any step can recover.
4. **Never auto-delete on uncertainty.** Missing part, unknown error, checksum mismatch, or failed
   read = mark and report. Only explicit user delete/purge moves data to Trash; only the purge job
   removes Telegram messages.
5. **Retry policy is typed.** Auth: pause and ask user. Permission: remove worker/retry with main.
   FloodWait: wait exact seconds + small jitter, resume. Network/timeout: exponential backoff with
   cap, resumable. NotFound: verify before any action. Cancelled: stop and clean only unreferenced
   parts. Local disk full: pause queue, keep journal. Unknown: preserve data, show error.
6. **Secrets stay secret.** API hash, sessions, bot tokens, encryption key never appear in logs,
   diagnostics, crash notes, or test fixtures. Tests use fake tokens.
7. **One change at a time on speed.** Add benchmark, record before, change one bottleneck, record
   after, keep the change only if the matrix improves without extra FloodWaits.
8. **Docs move with code.** Every gate updates README/release notes; the version badge is generated
   from the app version, not hand-edited.

### Test pyramid

| Layer | What it covers | Runs |
|---|---|---|
| Unit | Index merge, tombstones, conflicts, atomic write, vault, FloodWait parser, retry policy, slice plan, safe names | Every commit, CI |
| Integration (offline) | WebDAV PUT/GET/MOVE/DELETE with fake Telegram client, journal replay, trash/restore, health checks | Every commit, CI |
| Fault injection | Kill at checkpoints, full disk, corrupt files, bad JSON, revoked client, simulated 420, two-PC merge | Every release + nightly local |
| Live smoke | Small real-channel copy, read-back, delete/restore, pool fallback | Before release, manual/tagged, test channel only |
| Soak | 14-day RC run on real PCs, 250 GB+ | Once per major release |

CI should run offline only. Live Telegram tests stay manual with a dedicated test channel so tests
never touch a user's library.

---

## 9. Beta-exit scoreboard

| Gate | Now | 1.0 target | Status |
|---|---|---|---:|
| Silent data loss in tests | Not tested | 0 in fault matrix + soak | 🔴 |
| Local index crash safety | Temp + rename, no sync | Atomic + journal + 3 rolling copies | 🔴 |
| Remote index history | 1 copy, old deleted | Last 10 verified snapshots + manifest | 🔴 |
| Delete safety | Instant Telegram delete | 30-day Trash + confirmed purge | 🔴 |
| Overwrite safety | Old parts deleted after 120 s | Versions/conflict copies, delete after commit | 🔴 |
| Integrity proof | Size/parts only | SHA-256 manifest + background read-back + repair | 🔴 |
| Multi-PC conflicts | Newer mtime wins | Conflict copies, no silent winner | 🔴 |
| FloodWait handling | Parser can miss "wait of N" | Typed pause/resume queue, all forms tested | 🔴 |
| rclone direct write reliability | 2,000+ write errors in history | 0 unexplained errors in copy matrix | 🔴 |
| Recovery kit | None | Export + clean-PC restore drill | 🔴 |
| Rust tests | 6 | ≥ 60, meaningful + CI | 🔴 |
| CI and builds | None | Windows CI, signed artifacts | 🔴 |
| Speed proof | 2 single samples | Full matrix, published before/after | 🔴 |
| Auto-update | Link banner only | Signed update + rollback | 🔴 |
| Code signing | None | Signed exe, installer, manifest | 🔴 |
| Docs / version badge | `0.11.1 beta`, mixed JS/Rust | Current, Rust-first, recovery guide | 🔴 |
| Crash/soak proof | None | 14-day RC soak, 250 GB+, 3 PCs | 🔴 |

Update this table at each tag. 1.0 is allowed only when every row is green.

---

## 10. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Telegram rate limits / long FloodWaits | Uploads pause for minutes or hours; account risk | Per-account safe pace, exact wait pause, circuit breaker, queue instead of failure. Never add accounts to bypass a limit |
| Helper bot sessions revoked or channel removed | Pool loses workers; reads/writes fail | Drain, retry with main, clear UI status, reconnect flow; main is always the safe fallback |
| Migration bug loses index or parts | Lost access to files | Copy real data folders for dry runs; backup before migrate; v1/v2 readers; rollback marker; never delete old snapshot until verified |
| rclone direct mode stays unreliable | Failed copies, user distrust | Fix flags/WebDAV semantics; test 50-file matrix; if needed make bounded cache mode default |
| Trash/version retention grows without bound | Telegram storage and index bloat | Separate purge job, retention limits (30 days / last 5 versions), tombstone compaction, size report |
| Scope creep delays 1.0 | Beta lasts forever | Feature freeze at 0.19; parking lot for post-1.0; gates over dates |
| Code signing cost/lead time | SmartScreen warning blocks "trusted release" | Start in v0.16; certificate/trusted-signing budget decided week 1; if absent, 1.0 gate stays red |
| Secret leak via diagnostics or logs | Account/session compromise | Redaction allowlist, preview before export, fake fixture tests, secret scan, no raw config in report |
| Telegram deletes channel/account, or user loses password | Data is gone; app cannot fix | Document clearly in UI, README, and first-run backup guide; never claim 1.0 is a backup replacement |
| Performance work breaks safety pace | More FloodWaits / account limits | Benchmark includes wait counters; one change at a time; revert on wait regression |

---

## 11. First 10 tasks (start here, Week 1)

1. Add Windows CI workflow: check, test, renderer wiring, offline JS suites.
2. Add storage test helper + first 20 unit tests (merge, tombstones, conflicts, atomic write, retry).
3. Fix FloodWait parser and add tests for all known 420 strings; pause/resume test.
4. Add `atomic_write` and use it for index, base, and config; rotate local snapshots.
5. Add typed error enum + translation table; stop raw RPC text in UI.
6. Reproduce rclone copy/overwrite errors with a script and fix flags/stderr logging.
7. Build benchmark harness and record v0.15.0 baseline on the test channel.
8. Write the v2 state design (journal + snapshot + manifest + trash/versions) as a short ADR.
9. Draft the fault-injection test list and make test-channel fixtures (small files + fake secrets).
10. Decide code-signing path and budget; confirm the fixed defaults listed at the top of this plan.

---

## 12. What 1.0 promises and what it does not promise

**Promises, within tested limits**
- A file shown as Saved has Telegram-confirmed parts, a recorded SHA-256, a committed journal row,
  and a local snapshot. A file shown as Verified passed a full read-back hash. The channel keeps
  the last 10 verified index snapshots. A recovery kit can rebuild the drive on a clean PC.
- You can undo a delete for 30 days, restore an overwritten version, and see both sides of a conflict.
- A crash, network cut, FloodWait, revoked helper, corrupt local file, or failed repair does not
  silently lose a file; the app tells you what happened and keeps a recoverable copy.
- Speed claims come with a measured benchmark table and do not come from removing the safety pace.
- Releases are signed, updates can roll back, and diagnostics never contain secrets.

**Limits, stated in the app and README**
- If the Telegram channel is deleted, or the Telegram account is banned or lost, the files in it are
  gone. Tele2Drive cannot recover them. The recovery kit stores metadata and restore steps, not file
  copies. Keep irreplaceable data in an independent backup (3-2-1 rule).
- If the encryption password is lost, encrypted files cannot be recovered by anyone, including us.
- Telegram was not designed as a backup service and can change its limits or terms.
- Tele2Drive is still unofficial and not affiliated with Telegram.
