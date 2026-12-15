# STYLEGUIDE.md — Panoptes UI & Design System

## 1. Visual Theme & Color Palette
* **Theme:** **Dark mode only.** No light-mode toggle or fallback.
* **Base Surfaces:** Deep slate/zinc neutral hierarchy (`slate-950` app canvas, `slate-900` primary cards/panes, `slate-850`/`slate-800` elevated headers, hover rows, and inputs, `slate-700` 1px subtle borders).
* **Typography:**
  * **UI & Headings:** Inter or system sans-serif (`text-slate-100` primary, `text-slate-400` secondary/metadata).
  * **Code, Rule IDs, Git SHAs & Queries:** JetBrains Mono / Fira Code (`font-mono`).
* **Accessibility (WCAG-AA):** All text and interactive badges must maintain at least a **4.5:1 contrast ratio** against their background. **Never signal severity, deployment status, or rule health by color alone**—always pair color with an explicit text label and/or icon.

### Semantic Color Tokens

| Category | State / Level | Tailwind / Color Pairing | Text & Icon Rule |
| :--- | :--- | :--- | :--- |
| **Rule Severity** | `CRITICAL` | `bg-red-950/80 text-red-300 border-red-700/60` | Always render `[Icon] CRITICAL` |
| | `HIGH` | `bg-orange-950/80 text-orange-300 border-orange-700/60` | Always render `[Icon] HIGH` |
| | `MEDIUM` | `bg-amber-950/80 text-amber-300 border-amber-700/60` | Always render `[Icon] MEDIUM` |
| | `LOW` | `bg-sky-950/80 text-sky-300 border-sky-700/60` | Always render `[Icon] LOW` |
| | `INFO` | `bg-slate-800 text-slate-300 border-slate-600` | Always render `[Icon] INFO` |
| **Deployment & Sync** | `LIVE / SYNCED` | `bg-emerald-950/70 text-emerald-300 border-emerald-700/50` | `fa-circle-check` + `LIVE` |
| | `TEST / DRY-RUN` | `bg-indigo-950/70 text-indigo-300 border-indigo-700/50` | `fa-flask` + `TEST` |
| | `DRIFT DETECTED` | `bg-amber-950/80 text-amber-300 border-amber-600` | `fa-triangle-exclamation` + `DRIFT` |
| | `DEPLOY FAILED` | `bg-red-950/80 text-red-300 border-red-600` | `fa-circle-xmark` + `FAILED` |
| | `DISABLED` | `bg-slate-800/80 text-slate-400 border-slate-700` | `fa-ban` + `DISABLED` |
| **Target Platforms** | `Wiz / Wiz Defend` | `bg-cyan-950/60 text-cyan-300 border-cyan-800/60` | Label `Wiz Defend` |
| | `CrowdStrike` | `bg-rose-950/60 text-rose-300 border-rose-800/60` | Label `CrowdStrike` |
| | `Google SecOps` | `bg-blue-950/60 text-blue-300 border-blue-800/60` | Label `Google SecOps` |

---

## 2. Keyboard-First Interaction Model
Panoptes is inspired by **Linear**, **Obsidian**, and **TheHive**. Detection engineers should be able to triage rules, inspect diffs, validate syntax, and trigger deployments without touching a mouse.

* **Discoverability:** Pressing `?` anywhere outside an active text/code input opens the **Keyboard Shortcuts Cheat-Sheet Modal**.
* **Focus Management:**
  * Visible high-contrast focus rings (`focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400`).
  * Pressing `Esc` exits Monaco Editor focus, closes open modals/drawers, or clears active search filters.
* **Core Global & View Shortcuts:**
  * `Cmd/Ctrl + K`: Open global command/rule quick-switcher (`<dialog>` palette).
  * `/`: Focus the rule catalog filter/search bar.
  * `J` / `K`: Navigate down / up through rule rows in table views.
  * `Enter`: Open the highlighted rule in the split-pane editor/inspector.
  * `E`: Focus the Monaco query editor on a rule detail page.
  * `Cmd/Ctrl + Enter`: Run syntax validation (`verifyRule` / dry-run) against target vendor APIs.
  * `Cmd/Ctrl + S`: Open the "Publish New Version" commit modal (never silently overwrites a live rule).

---

## 3. Iconography (Font Awesome Free)
Use **Font Awesome Free (v6+ Solid & Regular)** consistently to aid rapid scanning of platforms, rule states, and actions:
* **Accessibility Rules:**
  * Decorative icons adjacent to visible text **must** carry `aria-hidden="true"`.
  * Icon-only buttons (e.g., copy Git SHA, close modal) **must** carry an explicit `aria-label` and `title`.
  * Primary action buttons (e.g., *Publish Version*, *Deploy*, *Rollback*) **must** pair an icon with a visible text label—never use an icon alone.
* **Standard Icon Vocabulary:**
  * Rules / Detections: `fa-shield-halved`
  * Rule Version / Git Commit: `fa-code-branch` / `fa-code-commit`
  * Rollback: `fa-rotate-left`
  * Exceptions / Allowlists: `fa-filter-circle-xmark`
  * Efficiency / Telemetry Stats: `fa-chart-line`
  * Drift / Warning: `fa-triangle-exclamation`
  * Syntax Check / Dry-Run: `fa-vial-circle-check`

---

## 4. Layout, Markup & Progressive Enhancement
* **Stack:** Server-rendered **Django Templates** + **Tailwind CSS** + **HTMX** for partial page updates + **Django Channels (WebSockets)** for live background job progress (deployment pipelines, retro-hunts, and drift checks).
* **Progressive Enhancement:**
  * Prefer semantic HTML (`<main>`, `<nav>`, `<article>`, `<table>`, `<dialog>`, `<form>`).
  * Every HTMX-powered state change (toggling a rule, adding an exception, triggering a deployment) must map to a standard Django view that works via regular HTTP `POST` with CSRF protection when JavaScript/HTMX is degraded.
* **Code Editor Integration (Monaco Editor):**
  * Configure Monaco with a custom slate dark theme (`panoptes-dark`, background `#0f172a` / `slate-900`) matching the surrounding card chrome.
  * Pair the editor pane with a live **Validation & Dry-Run Output Drawer** updated via HTMX/WebSockets so vendor API syntax errors appear inline without full-page reloads.

---

## 5. Modals & Confirmation Dialogs
* **Never use native browser dialogs** (`window.confirm()`, `window.alert()`, `window.prompt()`).
* All confirmations and overlays must use the native HTML **`<dialog>`** element styled for the dark theme (`bg-slate-900 text-slate-100 border border-slate-700 rounded-lg shadow-2xl backdrop:bg-slate-950/80 backdrop:backdrop-blur-xs`).
* **Required Modal Behaviors:**
  * Traps keyboard focus (`Tab` / `Shift+Tab`) while open.
  * Closes cleanly on `Esc` or backdrop click, returning focus to the triggering element.
  * Can be populated dynamically via HTMX (`hx-target="#global-modal-content"`) or rendered statically in base templates (such as the `?` shortcuts modal).
* **Mandatory Confirmation Modals:**
  * Deploying a rule to `LIVE` production targets.
  * Executing a version rollback.
  * Disabling an active production detection rule.
  * Overwriting vendor console drift.

