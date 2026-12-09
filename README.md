<div align="center">
  <img src="assets/icon.png" alt="IPShield Logo" width="96" height="96" />

  <h1>IPShield</h1>

  <p>
    🌐 <strong>English</strong> | <a href="README.ru.md">Русский</a>
  </p>

  <p>
    <strong>Smart Kill-Switch and Firewall for AI Tools and Desktop Apps</strong><br />
    Strict static-IP access control for <b>Claude Desktop</b>, <b>Claude Code CLI</b>, <b>OpenAI Codex</b>, <b>ChatGPT</b>, <b>Cursor</b>, <b>Perplexity</b>, <b>Gemini / Antigravity</b>, and any custom applications or domains.
  </p>

  <p>
    <a href="https://github.com/Ramzil11/IPShield/releases/latest"><img src="https://img.shields.io/github/v/release/Ramzil11/IPShield?label=Release&color=38BDF8&style=flat-square" alt="Latest Release" /></a>
    <a href="https://github.com/Ramzil11/IPShield/actions"><img src="https://img.shields.io/github/actions/workflow/status/Ramzil11/IPShield/ci-cd.yml?branch=prod&label=CI%2FCD&style=flat-square" alt="CI/CD Status" /></a>
    <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-0078D4?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Electron-44-47848F?style=flat-square&logo=electron&logoColor=white" alt="Electron" />
    <img src="https://img.shields.io/badge/TypeScript-7.0-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Ramzil11/IPShield/releases/latest">
      <img src="https://img.shields.io/badge/%E2%AC%87%20Download%20IPShield-macOS%20(.dmg)%20%26%20Windows%20(.exe)-10B981?style=for-the-badge" alt="Download IPShield" />
    </a>
  </p>
</div>

---

## About

When working with geo-sensitive AI services and CLI agents (**Claude**, **Claude Code**, **Codex**, **ChatGPT**, **Cursor**), it is critical that traffic originates **only** from a dedicated static VPN/Proxy IP address. An accidental VPN disconnect or server switch mid-session can trigger account flags or bans.

**IPShield** handles this automatically in the background:
- Bind your static IP addresses to specific applications and domains (for example, `VPN #1` exclusively for **Claude**, and `VPN #2` exclusively for **Codex**).
- Whenever your current public IP does not match the allowed IP(s) for a rule, **IPShield** immediately **suspends the app's processes** (without closing windows or losing session state) and **blocks its domains** system-wide.
- As soon as you reconnect to an allowed static IP, access is automatically restored.

### Key Features
- **Per-Rule IP Binding**: assign different static IP addresses to different AI tools and workflows.
- **Context-Preserving Process Freezing**: instead of forcefully terminating apps (`kill`), processes are paused (`SIGSTOP` on macOS / `NtSuspendProcess` on Windows) and resume right where they left off once the allowed IP is back.
- **Browser & API Domain Blocking**: automatic OS-level filtering for service domains (`claude.ai`, `api.anthropic.com`, `chatgpt.com`, `api.openai.com`, etc.).
- **Streamlined Single-Window UX (React + shadcn/ui)**: one-field search to add installed apps or built-in presets, a dedicated **Web Page / Domain** flow, bottom sheets for managing the **IP List**, inline renaming, and fail-closed defaults so newly added apps are protected immediately until you select allowed IPs.
- **Menu Bar / System Tray Indicator**: a shield icon reflects live protection status (🟢 Active / 🟡 Partially Open / 🔴 Blocked) and displays your current public IP on click.
- **Managed App Startup (Startup Guard)**: detects OS-level autostart entries (macOS Login Items / LaunchAgents, Windows Run Registry / Startup folder) that could launch a protected app before your VPN and IPShield are ready, migrates them to IPShield in one click, and launches the app only after an allowed static IP is verified.
- **Cross-Platform Auto-Launch (macOS, Windows, Linux)**: starts IPShield protection automatically on boot or login, with a one-click toggle directly in the tray menu.
- **Built-In Auto-Updater**: checks GitHub Releases for new versions and updates in one click right from the app.

---

## Installation

### macOS

#### Option 1. One-Line Terminal Install (Recommended)
Installs the latest release into `/Applications` and clears the macOS Gatekeeper quarantine flag:
```bash
curl -fsSL https://raw.githubusercontent.com/Ramzil11/IPShield/main/install.sh | bash
```

#### Option 2. Manual Download (.dmg)
1. Download the disk image for your Mac architecture from the **[Releases](https://github.com/Ramzil11/IPShield/releases/latest)** page:
   - **IPShield-arm64.dmg** — for Apple Silicon Macs (M1, M2, M3, M4)
   - **IPShield-x64.dmg** — for Intel Macs  
   Then drag `IPShield.app` into your **Applications** folder.
2. Since the app is not notarized with a paid Apple Developer certificate, macOS may show an *"IPShield is damaged and can't be opened"* warning on first launch. Run this command in Terminal to allow it:
   ```bash
   xattr -cr /Applications/IPShield.app
   ```

> [!TIP]
> You only need to do this once — future in-app updates work in a single click without repeating Gatekeeper steps.

---

### Windows
Download the installer **[IPShield-Setup-win-x64.exe](https://github.com/Ramzil11/IPShield/releases/latest)** (or the portable build `IPShield-win-x64-portable.exe`).  
*(If Windows SmartScreen appears, click "More info" → "Run anyway".)*

---

## Screenshots

<table>
  <tr>
    <td align="center" width="33%">
      <img src="assets/screenshots/main-overview.png" alt="IPShield Main Overview" />
      <br />
      <sub><b>Main Overview</b><br />Live public IP and real-time status of every rule</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/rule-editor.png" alt="Rule Inspector" />
      <br />
      <sub><b>Rule Inspector</b><br />Allowed IP checkboxes, launch after IP check, and protected targets</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/ips-matrix.png" alt="Allowed IP List" />
      <br />
      <sub><b>IP List & Binding</b><br />Dedicated VPN IPs with linked app icons and quick manual entry</sub>
    </td>
  </tr>
</table>

---

## High-Level Architecture

The application is split into an isolated UI layer (**Renderer**) and a system core (**Main Process**) that continuously compares your current external IP against the rule matrix and drives process freezing, domain filtering, and IP-verified app startup:

```mermaid
flowchart TD
    subgraph UI["Renderer Process (React 19 + shadcn/ui Control Window & Tray)"]
        A["Main Screen & Current IP Card"]
        B["Add App / Web Page & Rule Inspector Sheets"]
        C["Allowed IP List Sheet"]
    end

    subgraph Core["Main Process (IPShield Core)"]
        D["IP Monitor (Redundant External IP Check)"]
        E["Store (Rules & IP Bindings Storage)"]
        F{"Check: Is current IP allowed for rule?"}
        G["Layer 1: Process Guard"]
        H["Layer 2: Domain Firewall"]
        I["Layer 3: Startup Guard"]
    end

    UI <-->|"IPC Bridge (window.ipshield)"| Core
    D --> F
    E --> F
    F -->|"No (Block)"| G
    F -->|"No (Block)"| H
    F -->|"Yes (Allow)"| G
    F -->|"Yes (Allow)"| H
    F -->|"Yes (Launch if enabled)"| I

    G -->|"SIGSTOP / SIGCONT (macOS)\nNtSuspend / NtResume (Windows)"| OS_PROC["Process Trees (App & CLI)"]
    H -->|"Isolated hosts block + DNS flush"| OS_NET["OS Network Stack & Browsers"]
    I -->|"OS Autostart Audit + Safe Launch"| OS_BOOT["Protected Apps on Boot"]
```

1. **IP Monitor (`src/main/ipMonitor.ts`)** — polls a pool of independent IP lookup endpoints with short timeouts to detect external IP changes immediately.
2. **Store (`src/main/store.ts`)** — local persistent storage (`ipshield-config.json` inside Electron's `userData` directory) mapping rules (`appPaths`, `processes`, `domains`) to allowed IPs.
3. **Process Guard (`src/main/processGuard.ts`)** — scans the OS process table, matches parent and child process trees by app bundle paths and CLI arguments, and suspends/resumes them as rule status changes.
4. **Domain Firewall (`src/main/domainFirewall.ts`)** — manages an isolated `# >>> IPSHIELD START >>>` block in the system `hosts` file (using a one-time ACL permission setup so it won't keep prompting for passwords) and flushes the OS DNS cache.
5. **Startup Guard (`src/main/startupGuard.ts`)** — audits OS autostart entries (macOS Login Items & `LaunchAgents`, Windows `Run` registry & Startup folder) for protected apps, migrates them to IPShield, and automatically launches configured apps only once an allowed IP is active.

---

## System Requirements

- **Operating System**:
  - **macOS** 12.0 (Monterey) or later (Apple Silicon `arm64` / Intel `x64`)
  - **Windows** 10 / 11 (`x64`)
- **Building from source**:
  - **Node.js** `>= 22.x`
  - **npm** `>= 10.x`

---

## Development: Building from Source

### 1. Clone and install dependencies
```bash
git clone https://github.com/Ramzil11/IPShield.git
cd IPShield
npm install
```

### 2. Run in development mode
```bash
npm start
```

### 3. Run automated tests (Vitest)
```bash
npm test
```

### 4. Build local installers (`.dmg` / `.exe`)
```bash
# Build for macOS (.dmg and .zip)
npm run pack:mac

# Build for Windows (NSIS installer and Portable .exe)
npm run pack:win
```

---

## License

This project is open-source software licensed under the **[MIT License](LICENSE)**.
