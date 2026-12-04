# Vigil.app v2 — spec (contract between backend `scanner/src/*` and frontend `scanner/ui/*`)

Goal: a full antivirus that looks like Apple shipped it, with an agentic layer. Native macOS window
(tao + wry, already in `scanner/src/app.rs`), multi-screen, live scan visibility like Malwarebytes /
Kaspersky but with Apple restraint. Backend = Rust (tiny_http, blocking, threads). Frontend = vanilla
HTML/CSS/JS, no build step, no frameworks, no CDNs, everything embedded in the binary.

## 1. Window & chrome (backend: app.rs)
- Window 1120x740, min 900x600, transparent titlebar + full-size content view, title "Vigil".
- Native sidebar material: apply `NSVisualEffectMaterial::Sidebar` via the `window-vibrancy` crate
  (macOS only). WebView must be transparent (`with_transparent(true)`), so the page's sidebar area has
  `background: transparent` and the content area paints its own opaque background.
- Keep the init-script drag strip (top 52px of content area = toolbar region, draggable; buttons inside
  it must remain clickable — use `-webkit-app-region`-style JS: only start drag on mousedown on
  elements with `data-drag`).
- Bundle icon: `assets/icon-1024.png` (ImagineArt-generated). `scripts/make-app.sh` builds the .icns
  from it (sips → iconset → iconutil). Remove the swift-generated icon code.

## 2. Screens (frontend)
Left sidebar (220px, vibrancy, traffic lights sit above it), macOS Mail/Settings style list with
SF Symbol glyph + label, selected row = accent-tinted rounded rect. Sections:

**Protection** — Overview · Scan · Quarantine · History
**Intelligence** — Threat Intel · Agent
**(bottom)** — Settings

1. **Overview** — the glass shield (~180px): a real-time 3D shield (§7), with `assets/shield.png` as
   the static fallback (desaturated/greyscale + lower opacity when protection is off or threats need
   attention, normal when protected).
   Title (Large Title): "Your Mac is protected" / "Attention needed" / "Real-time protection is off".
   One line of secondary text. Primary button "Quick Scan". Below: a grouped inset list (macOS
   Settings style, NOT cards with shadows) of 4 rows, each label left / value right / chevron:
   Last scan (relative time + result) → History · Real-time protection (On/Off) → Settings ·
   Threat intelligence ("N signatures · updated 2h ago") → Threat Intel · Agent ("Learned N threats
   today" / next run time) → Agent.
2. **Scan** — idle: three selectable rows (Quick Scan: "Downloads, Desktop, Documents, Applications
   and startup items"; Full Scan: "Your home folder and Applications"; Custom Scan: "Choose a folder…"
   opens native picker) + "Start Scan" button.
   Running (the important one): large circular progress (thin ring, determinate once total known,
   indeterminate while counting), percentage in the middle; under it the **current file path**
   (monospaced SF Mono 11px, middle-truncated, updates live); a stats row: Files scanned · Threats ·
   Elapsed · Remaining (estimate); a three-step stage list with state glyphs: "Malware signatures
   (ClamAV)", "npm packages", "Network indicators"; a live log (last ~200 scanned paths, newest at
   bottom, fading, monospaced, auto-scroll) collapsible via "Show Details"; "Stop" button.
   Done: result headline ("No threats found" / "3 threats found"), summary line (files, duration),
   findings list grouped by severity; each finding row: SF Symbol, name/detail, path (secondary),
   actions: Quarantine · Show in Finder · Explain (agent) · (for package/ioc findings no quarantine;
   show the source link instead). "Quarantine All" when >1 file findings.
3. **Quarantine** — table: name, original location, threat, date. Row actions Restore / Delete
   (Delete asks for native-style confirm sheet, in-page). Empty state: SF Symbol + "No quarantined
   items".
4. **History** — table of past scans: date, type, files, threats, duration, result glyph. Click → detail
   (same findings list as Scan done view).
5. **Threat Intel** — segmented control: Packages · Hashes · Domains · Rules, search field in toolbar,
   table rows with status shown as a small coloured dot + "Verified" / "Unverified" text (NO pills),
   added date, source (link opens in default browser via /api/open-url). Header line: counts + last
   updated. Button "Update Now" (runs deterministic updater).
6. **Agent** — the agentic layer. Top: agent identity row ("Vigil Agent · Hermes · model name"),
   status (Idle / Running), next scheduled runs for both jobs, buttons "Check Feeds Now" and
   "Research Now". Main: activity timeline from git history of vulnerabilities.md (each intel commit =
   one entry: relative time, actor = "Feeds" or "Agent research", message humanized e.g. "Added 6
   malicious npm packages, promoted 2 to verified"), expandable to show the entries added (diff
   rows). Also "Ask Vigil" text field at bottom: free-form question answered by the agent using the
   current intel + last scan as context (POST /api/agent/ask).
7. **Settings** — macOS Settings grouped form: Real-time protection toggle (NSSwitch-style),
   Watched folders list (+/-), Exclusions list (+/-), Virus definitions (ClamAV version, signature
   date, "Update Definitions" → freshclam), Threat intel file path, Agent schedule (read-only text),
   Notifications toggle.

## 3. Design system — Apple macOS HIG, end to end
Use macOS (not iOS, not apple.com marketing) HIG tokens as CSS custom properties, each with a
`/* HIG: ... */` comment. Font: `-apple-system, BlinkMacSystemFont, "SF Pro Text", ...`; mono:
`ui-monospace, "SF Mono", Menlo`.
Type scale (macOS HIG, pt=px): Large Title 26/32 regular · Title 1 22/26 · Title 2 17/22 · Title 3
15/20 · Headline 13/16 bold · Body 13/16 · Callout 12/15 · Subheadline 11/14 · Footnote 10/13 ·
Caption 1 10/13 · Caption 2 10/13 medium. Window titles/section headers semibold.
Colours: macOS dynamic system colours, light + dark via `prefers-color-scheme`:
label / secondaryLabel / tertiaryLabel / quaternaryLabel, separator, windowBackground
(#ECECEC / #1E1E1E), controlBackground (#FFFFFF / #1E1E1E), underPageBackground, systemBlue
(#007AFF / #0A84FF), systemGreen (#28CD41 / #32D74B), systemOrange, systemRed (#FF3B30 / #FF453A),
selectedContentBackground, controlAccent. Corner radii: window content 10, grouped list 10, buttons
6 (push buttons) / 980 only for the single primary hero button if any — prefer macOS push buttons
(height 28 regular, 22 small; primary = accent fill white label).
Spacing on a 4px grid; content padding 24–32px. Motion: 200–300ms ease-out, respects
`prefers-reduced-motion`.
**Icons: real SF Symbols**, exported at build time to PNG by a Swift script (`scripts/sf-symbols.swift`,
NSImage(systemSymbolName:) → 2x template PNGs) into `scanner/ui/assets/sym/*.png`, committed, used via
CSS `mask-image` so they take `currentColor`. Needed at least: shield.lefthalf.filled,
magnifyingglass, archivebox, clock.arrow.circlepath, antenna.radiowaves.left.and.right (or
network), sparkles, gearshape, checkmark.circle.fill, exclamationmark.triangle.fill,
xmark.octagon.fill, folder, doc, shippingbox, globe, chevron.right, arrow.clockwise, trash,
arrow.uturn.backward, eye, plus, minus, stop.fill, bolt.shield.
**Banned**: pills/badges/chips, eyebrows/kicker labels above titles, gradients on UI chrome, drop
shadows on cards, emoji, filler copy, stats nobody asked for, "AI" sparkle-spam. One accent colour.
Every word on screen must earn its place.

## 4. HTTP API (127.0.0.1, JSON; existing Host/Origin/Content-Type guard stays on ALL routes)
Files: frontend split into `ui/index.html`, `ui/app.css`, `ui/app.js`, `ui/assets/**`; backend serves
them embedded (`include_bytes!`/`include_str!`, correct content types, `GET /` → index.html,
`GET /app.css`, `/app.js`, `/assets/...` whitelist only).

State dir: `~/Library/Application Support/Vigil/` (`history/<id>.json`, `quarantine/<id>/file` +
`meta.json`, `settings.json`).

| Method & path | Body → Response |
|---|---|
| GET /api/status | `{protected:bool, realtime:bool, clamscan:bool, clamav_db:bool, clamav_version:"1.5.5", sigs_date:"...", intel:{counts:{hashes,packages,domains,yara}, updated:ISO}, last_scan:{id,finished:ISO,kind,threats,files}\|null, quarantine_count:n, agent:{running:bool, next_runs:[{job:"update"\|"scout", at:ISO}], learned_today:n}}` |
| POST /api/scan | `{kind:"quick"\|"full"\|"custom", path?:string}` → `{id}`; 409 if a scan is running |
| GET /api/scan/progress | `{id, state:"idle"\|"counting"\|"scanning"\|"done"\|"cancelled"\|"error", kind, targets:[paths], stage:"clamav"\|"packages"\|"iocs"\|null, stages:{clamav:"pending\|running\|done\|skipped", packages:..., iocs:...}, current:string\|null, files_scanned:n, files_total:n\|null, threats:n, started:ISO, elapsed_ms:n, recent:[last 200 paths], findings:[Finding], error?:string}` — frontend polls every 200ms while running |
| POST /api/scan/cancel | `{}` → `{ok}` (kills clamscan child) |
| GET /api/history | `[{id, kind, started, duration_ms, files, threats, targets}]` newest first |
| GET /api/history/<id> | full record incl. `findings` |
| POST /api/quarantine | `{path}` (must be a finding path from the last scan or a history record) → `{id}`; moves file into quarantine dir, chmod 000 the copy |
| GET /api/quarantine | `[{id, name, original_path, threat, date, size}]` |
| POST /api/quarantine/restore · /delete | `{id}` → `{ok}` |
| POST /api/reveal | `{path}` (existing; allowed for any finding path in last scan/history) |
| POST /api/choose | existing native folder picker |
| POST /api/open-url | `{url}` http(s) only → `open <url>` |
| GET /api/intel | parsed intel: `{updated, hashes:[{sha256,name,source,added,status}], packages:[{ecosystem,package,versions,advisory,source,added,status}], domains:[...], yara:[{name,source,added,status}]}` |
| POST /api/update | existing deterministic updater run; returns `{ok, summary}` |
| GET /api/agent | `{model, provider, jobs:[{id,name,schedule,last_run,next_run,last_status}], running:bool, activity:[{commit, at:ISO, actor:"feeds"\|"agent", message, added:{packages,hashes,domains}, promoted:n}]}` — jobs from `~/.hermes/cron/jobs.json`, activity from `git log --format=%H%x09%aI%x09%s -- vulnerabilities.md` (limit 50) in the intel file's repo; actor = "agent" when the subject contains `[llm` (ingest-llm commits look like `intel: +2 packages, +9 hashes, +1 domains [llm, unverified]`; feed commits like `intel: +6 packages, +0 hashes, +0 domains, 2 promoted`) |
| GET /api/agent/activity/<commit> | rows added in that commit (parse `git show <commit> -- vulnerabilities.md` `+|` table lines) |
| POST /api/agent/run | `{job:"update"\|"scout"}` → runs in background: update = same as /api/update; scout = `hermes cron run <job id>` then `hermes cron tick` (verify with `hermes cron run --help`; hermes binary at `~/.local/bin/hermes`) → `{ok}` |
| POST /api/agent/ask | `{question}` → `{answer}`; OpenRouter chat completion (`https://openrouter.ai/api/v1/chat/completions`, key from env `OPENROUTER_API_KEY` or `~/.hermes/.env`, model from scout job in jobs.json, fallback `qwen/qwen3.7-flash`), system prompt = concise security assistant, context = intel counts + last scan findings (truncate to ~6k chars). 30s timeout. Never log the key. |
| POST /api/explain | `{finding}` → `{answer}`; same LLM path, prompt: what this is, risk, what to do, ≤ 90 words |
| GET/POST /api/settings | `{realtime:bool, watched:[paths], exclusions:[paths], notifications:bool}` |
| POST /api/definitions/update | runs `freshclam` (no sudo; report its output if it fails) → `{ok, output}` |

**Finding** = `{kind:"clamav"\|"package"\|"ioc", severity:"MALICIOUS"\|"SUSPICIOUS", path, detail, source}` (existing).

## 5. Scan engine changes (backend)
- Quick targets: `~/Downloads ~/Desktop ~/Documents /Applications ~/Library/LaunchAgents
  /Library/LaunchAgents /Library/LaunchDaemons` (skip missing). Full: `~ /Applications`. Exclusions
  from settings + always skip `~/Library/Caches`, `.git`, `~/.Trash`.
- Counting thread (walkdir, respects exclusions) fills `files_total` while scanning starts.
- ClamAV: run `clamscan -r --no-summary` WITHOUT `--infected` and stream stdout line by line:
  `path: OK` → files_scanned++, current=path, push recent; `path: Sig FOUND` → finding. Use
  `--exclude-dir` regexes for exclusions. Child handle stored for cancel. Keep default-DB + `.vigil`
  DB handling from clamav.rs. If clamscan is missing, fall back to Rust hashing walk (also streams
  progress).
- Then packages + iocs stages (existing code), update stage states.
- Save history record on finish/cancel.
- Real-time protection: `notify` crate watching `watched` folders (default ~/Downloads, ~/Desktop)
  when enabled; debounce 3s; batch new/modified files into one `clamscan` + hash check; on a hit:
  macOS notification via `osascript -e 'display notification ...'` (if notifications on), record in
  history as kind "realtime". Starts with the app.
- Menu bar extra (optional, do it if time allows): `tray-icon` with Open Vigil / Quick Scan /
  Real-time protection ✓ / Quit.

## 6. Verification
`cargo test`, `cargo clippy -- -D warnings`, `scripts/make-app.sh`, launch the app, run a Quick Scan
with an EICAR file in ~/Downloads (`/tmp` copy is fine for custom), screenshot every screen to
`/tmp/vigil-shots/*.png` (light and dark).

## 7. Motion (Three.js, optional)
Real-time 3D is progressive enhancement: every visual below has a static fallback that stays in place
unless a WebGL frame is actually on screen. Restraint rule: motion reports state, it never decorates.
- Code: `ui/assets/motion.js` (ES module, `<script type="module" src="/assets/motion.js">`, allowed by
  `script-src 'self'`), Three.js r170 vendored in `ui/assets/vendor/` (see its README for version and
  licence). No CDN, no import map (it would need an inline script); imports are relative paths.
- API: `window.VigilMotion.mount(el, {kind:'hero'|'scan'|'orb', state})` returns `{setState, destroy}`
  or `null` when WebGL is unavailable. `app.js` wraps it (`Motion.mount`) so calls made before the module
  has loaded attach later, and so a failure leaves the static UI untouched.
- State: hero `{protection:'protected'|'attention'|'off'}`; scan `{scanning, progress, files,
  filesPerSec, threats, done, result}`; orb `{running}`.
- Overview hero: extruded bezier shield, `MeshPhysicalMaterial` glass (transmission, ior 1.45, clearcoat,
  iridescence) lit by a PMREM `RoomEnvironment`, refracting a soft state-coloured light. Protected = blue
  to teal, attention = amber with a slow breathing pulse, off = desaturated and dim. 600ms colour
  cross-fade, slow float and yaw, pointer parallax with spring damping.
- Scan (running): behind the existing ring, each newly scanned file (`files_scanned` delta of the 200ms
  poll) sends a streak of particles curving into a glass core, speed tied to files/sec (cap 3000 GPU
  points); a thin light sweep loops through the core; a new threat adds a red burst and a ring ripple. On
  completion the particles settle and the core eases to green (clean) or amber (threats) for ~1.3s before
  the result view replaces it.
- Agent: the sparkles tile becomes a 40px iridescent glass orb that runs faster and brighter while
  `agent.running`.
- Hygiene: one shared renderer/scene/camera (the canvas moves into the mounted element; geometry,
  materials and textures are disposed on unmount; the renderer is released after 30s idle), DPR capped
  at 2, loop only while the element is on screen and the document is visible,
  `ResizeObserver` sizing, shaders compiled asynchronously before the first frame,
  `prefers-reduced-motion` = one static frame and no particles, light and dark both supported
  (ACESFilmic tone mapping, sRGB output). Screen transitions: opacity + 6px translate, 220ms ease-out.

