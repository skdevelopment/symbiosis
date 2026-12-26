# Installing Symbiosis

Symbiosis distributes stripped native CLI/daemon binaries (`symbiosis`, `symbiosis-broker`, `symbiosis-approval`, `symbiosis-supervisor`) and **Tauri v2 Studio** desktop installers (with all four daemon binaries bundled as Tauri `externalBin` sidecars) for **Linux**, **macOS**, and **Windows**.

> **Zero Unverified `curl | sh`:** Symbiosis never asks you to pipe an unsigned remote script into a shell. Tagged `v*.*.*` GitHub Releases fail closed unless `SYMBIOSIS_RELEASE_SIGNING_KEY` is configured, shipping `SHA256SUMS.txt` and an Ed25519-signed `manifest.json` verified offline by `symbiosis_policy::SignedUpdateVerifier`.

---

## 1. Prebuilt Releases (GitHub Releases)

Download the archive or desktop installer for your platform from [GitHub Releases](https://github.com/skdevelopment/symbiosis/releases):

| Platform | CLI & Daemon Archive | Tauri v2 Desktop Installer |
| :--- | :--- | :--- |
| **Linux `x86_64`** | `symbiosis-<ver>-linux-x86_64.tar.gz` | `.AppImage`, `.deb` |
| **Linux `aarch64`** | `symbiosis-<ver>-linux-aarch64.tar.gz` | Build from source (below) |
| **macOS Apple Silicon (`arm64`)** | `symbiosis-<ver>-macos-arm64.tar.gz` | `.dmg` |
| **macOS Intel (`x86_64`)** | `symbiosis-<ver>-macos-x86_64.tar.gz` | `.dmg` |
| **Windows `x86_64`** | `symbiosis-<ver>-windows-x86_64.zip` | `.msi`, NSIS `-setup.exe` |

### Verify Checksums & Ed25519 Signature Before Extraction

```bash
# Linux / macOS: verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS.txt    # Linux
shasum -a 256 --ignore-missing -c SHA256SUMS.txt # macOS
```

```powershell
# Windows (PowerShell): verify SHA-256 checksum
Get-FileHash .\symbiosis-<ver>-windows-x86_64.zip -Algorithm SHA256
```

In-app and programmatic updates use `symbiosis_policy::SignedUpdateVerifier` (`crates/symbiosis-policy/src/updater.rs`), which enforces:
1. **Fail-closed pinned Ed25519 trust store** (rejects empty/revoked/unknown keys and weak public keys).
2. **Strict Ed25519 signature verification (`verify_strict`)** over the domain-separated canonical `ReleaseManifest`.
3. **Strict SemVer 2.0.0 monotonicity** (`candidate > current`, blocking downgrade & replay attacks unconditionally).
4. **Exact byte-size + constant-time SHA-256 verification** of artifact bytes **before** extraction.
5. **Zero zip-slip path validation** (blocks `..`, absolute paths, Windows drive/UNC prefixes, NUL bytes, and escaping symlinks).

---

## 2. Package Manager Templates

> **Template Notice:** The files under [`scripts/packaging/`](../scripts/packaging/) contain placeholder SHA-256 values (`SKIP` / `REPLACE_WITH_*_SHA256`) and are **packaging templates**—not directly installable from a raw git checkout until populated from a tagged GitHub Release's `SHA256SUMS.txt` (or published to a tap/AUR/Scoop bucket).

### Homebrew (macOS & Linuxbrew)

Template: [`scripts/packaging/symbiosis.rb`](../scripts/packaging/symbiosis.rb) (uses `on_arm` / `on_intel` blocks)

```bash
# After updating the template's sha256 values from SHA256SUMS.txt in your Homebrew tap:
brew tap skdevelopment/symbiosis
brew install symbiosis
```

### Arch Linux / Omarchy (AUR / `PKGBUILD`)

Template: [`scripts/packaging/PKGBUILD`](../scripts/packaging/PKGBUILD) (`--locked` / `--frozen`)

```bash
# After replacing sha256sums=('SKIP') with the release tarball SHA-256:
cd scripts/packaging
makepkg -si
```

### Windows Scoop

Template: [`scripts/packaging/symbiosis.json`](../scripts/packaging/symbiosis.json)

```powershell
# After replacing REPLACE_WITH_WINDOWS_X86_64_SHA256 with the hash from SHA256SUMS.txt:
scoop install .\scripts\packaging\symbiosis.json
```

---

## 3. Building From Source

### Prerequisites

- **Rust** stable toolchain `1.85+` (Edition 2024) with `rustfmt` and `clippy`
- **Node.js** `20+` (for `apps/desktop` Tauri v2 Studio frontend)

#### Linux Desktop Build Dependencies (Ubuntu / Debian)

Only needed if building the Tauri v2 desktop bundle (`apps/desktop`):

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential curl wget file libxdo-dev libssl-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf
```

### Build Core Rust Binaries (All OSes)

```bash
git clone https://github.com/skdevelopment/symbiosis.git
cd symbiosis

cargo build --release \
  -p symbiosis-cli \
  -p symbiosis-broker \
  -p symbiosis-approval \
  -p symbiosis-supervisor
```

Stripped binaries are written to `target/release/`:
- `symbiosis` (CLI: `up`, `run`, `accounts`, `config`, `connect`, `doctor`, `status`, `mcp`, `serve`, `version`)
- `symbiosis-broker` (core daemon + loopback HTTP/WS/SSE API)
- `symbiosis-approval` (privilege-separated native confirmation pill)
- `symbiosis-supervisor` (crash-recovery watchdog + atomic `InputLedger`)

### Build the Tauri v2 Studio Desktop App

```bash
cd apps/desktop
npm ci
npm run typecheck
npm run test
npm run tauri:build
```

*(To bundle the four daemon binaries as Tauri `externalBin` sidecars locally—matching `.github/workflows/release.yml`—copy them to `apps/desktop/src-tauri/binaries/<bin>-<target-triple>[.exe]` and pass `--config src-tauri/tauri.release.conf.json` to `npm run tauri -- build`.)*

---

## 4. OS Permissions Checklist

| OS | Required Permission for Live Control | Where to Grant |
| :--- | :--- | :--- |
| **macOS 14+** | Screen Recording + Accessibility | System Settings → Privacy & Security → *Screen & System Audio Recording* and *Accessibility* |
| **Linux Wayland** | `xdg-desktop-portal` ScreenCast + RemoteDesktop (`libei`) or wlroots virtual-input protocols | Granted interactively via your compositor's portal prompt |
| **Linux X11** | Active X11 display (`DISPLAY`) + `AT-SPI2` session bus (`org.a11y.Bus`) | Enabled by default on GNOME/KDE/XFCE; run `symbiosis doctor` to verify |
| **Windows 10/11** | Standard user session (no admin required for non-elevated windows; UIPI blocks controlling elevated admin windows unless elevated) | Run `symbiosis doctor` to verify WGC/DXGI & UIA |

Run `symbiosis doctor` after installation to confirm every driver and security check on your machine.
