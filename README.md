# Walmart `onn.` Android 14 Multi-Device Unlock & Root Wizard (`UNTESTED`)

> [!WARNING]
> **PARTIALLY TESTED UNIFIED WRAPPER:** This repository combines the SHA-256-verified native binaries and OTA/Magisk workflows from [`firejackson1/yoc-14-root-unlock`](https://github.com/firejackson1/yoc-14-root-unlock), [`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root), and [`openensemble/onn-4k-pro-unlock-root`](https://github.com/openensemble/onn-4k-pro-unlock-root) into a single cross-platform **Desktop GUI (`tkinter`) + Terminal CLI** app for **Linux and Windows**. Community-tested end-to-end on live hardware for **2024 onn. 4K Pro V1 (`SNA` / `16202347`)**; other profiles in this unified wrapper remain unverified end-to-end on hardware.

---

## Features & Graphical UI

* **Full Desktop Graphical UI (`onn_ui/gui.py`):** Dark-slate Tkinter window with ADB device dropdown, Wi-Fi IP connect, auto-detected model badge, 8-stage live progress checklist, scrollable receipt log, and one-click buttons for **Unlock & Root**, **Check Supported Device**, and **Scan Any `onn.` Compatibility (Read-Only)**.
* **Headless CLI Fallback (`onn_ui/cli.py`):** Automatically switches to an interactive terminal wizard over SSH or with `--cli`.
* **Zero `pip` Dependencies:** Runs on standard Python 3.10+ on both **Linux** and **Windows**.

---

## Supported & Recognized `onn.` Devices

### 1. Active Profiles (`assets/profiles.json`)

| Model | Codename | Serial | Android 14 Build | Bootloader | Slots | Flash Target | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **2023 onn. 4K Streaming Box (US, `15051976`)** | `YOC` | `GUSA` | `URO4.260304.011.B1` (`15051976`) | `01.01.260306.163417` | `_a` | `boot_a` (64 MiB) | Bundled `unlock_once_yoc` |
| **2023 onn. 4K Streaming Box (US, `16202347`)** | `YOC` | `GUSA` | `URO4.260304.092` (`16202347`) | `01.01.260306.163417` | `_a`, `_b` | `boot_a` / `boot_b` (64 MiB) | Bundled `unlock_once_yoc` *(untested on hardware)* |
| **2026 onn. 4K Pro V2 (US)** | `jarvis2` | `JUSA` | `URO3.260203.035.A1` (`15640252`) | `01.01.260525.135322` | `_a`, `_b` | `init_boot_a` / `_b` (8 MiB) | Bundled `unlock_once_jarvis2` |
| **2026 onn. 4K Pro V2 (CA / ROW)** | `jarvis2` | `JCA` | `URO3.260203.009.A2` (`15016191`) | `01.01.260304.134947` | `_a`, `_b` | `init_boot_a` / `_b` (8 MiB, US `15640252` patch source) | Bundled `unlock_once_jarvis2` |
| **2024 onn. 4K Pro V1 (`15051976`)** | `SNA` / `jarvis` | Any | `URO4.260304.011.B1` (`15051976`) | `01.01.260304.175641` | `_a`, `_b` | `boot_a` / `boot_b` (96 MiB) | Experimental `/dev/tee0` (`build_unlock_once_sna.sh` if locked) |
| **2024 onn. 4K Pro V1 (`16202347`)** | `SNA` / `jarvis` | Any | `URO4.260304.092` (`16202347`) | `01.01.260304.175641` | `_a`, `_b` | `boot_a` / `boot_b` (96 MiB) | **Tested on hardware** (`build_unlock_once_sna.sh` if locked) |

### 2. Recognized `onn.` Catalog & Universal `/dev/tee0` Scanner

Plugging in **any** other `onn.` model identifies it by name and guides you accordingly:

* **`coffey` (2025 onn. 4K Plus — SDMC `DV6116N`, Amlogic S905X5M) `[UNTESTED]`:**
  * **Temporary Local Root (Auto-Detected / `--ghostlock-coffey`) — *Untested in this wrapper*:** Integrates [`chaitan3/ghostlock-coffey`](https://github.com/chaitan3/ghostlock-coffey) (CVE-2026-43499) with a bundled, SHA-256-verified `aarch64` binary (`assets/bin/arm64-v8a/ghostlock`) for build `URO4.260304.011.B1` (kernel `5.15.196-android14-11-g3d26c188ef7e-ab14657224`) on a **locked bootloader**. Grants temporary `uid=0` + permissive SELinux (does not unlock bootloader or flash Magisk). Automatically detected by **Start One-Click Unlock & Root** and **Check Supported Device**, or run directly via `--ghostlock-coffey`.
  * **OP-TEE AVB Probe (`--scan-compat`):** Permanent `/dev/tee0` bootloader unlock remains unverified — run **`Scan Any onn. Compatibility (Read-Only)`** (`--scan-compat`) to safely probe `/dev/tee0`.
* **`XNA` (`onn_2k_gtv` — 2023 onn. FHD Stick, SDMC `DV6101K`, Amlogic S805X2):** High-probability OP-TEE AVB candidate — run **`Scan Any onn. Compatibility (Read-Only)`** (`--scan-compat`).
* **`wayne` (Realtek RTD1325, `UKRB` branch):** Flagged as Realtek silicon (not Amlogic OP-TEE).
* **`dopinder` (2021 4K UHD `STI6140`) & `stephen` (2021 FHD `DV6073S`):** Flagged as standard `fastboot flashing unlock` models.

---

## Quick Start

### Linux

```bash
git clone https://github.com/firejackson1/onn-14-oneclick-unlock-root.git
cd onn-14-oneclick-unlock-root
chmod +x install-linux.sh run.sh
./install-linux.sh
./run.sh
```

### Windows

1. Install [Python 3.10+](https://www.python.org/downloads/windows/) (leave **tcl/tk and IDLE** checked for the GUI).
2. Clone or download this repository and double-click **`run-windows.bat`** *(automatically downloads Google `platform-tools` `adb.exe` + `fastboot.exe` into `cache\platform-tools\` on first run)*.
3. Ensure the **Google USB / WinUSB** driver is installed in Windows Device Manager (or via [Zadig](https://zadig.akeo.ie/)) when the box enters Fastbootd (`18d1:4ee0`).

---

## CLI Reference

```bash
./run.sh                         # Launch graphical Tkinter desktop UI
./run.sh --cli                   # Force interactive terminal wizard
./run.sh --check-only            # Read-only status probe of a supported profile
./run.sh --scan-compat           # 100% read-only /dev/tee0 OP-TEE AVB scan on ANY device
./run.sh --ghostlock-coffey      # Run GhostLock temporary root on coffey (interactive shell)
./run.sh --jarvis2-app-unlock    # Use app-only ISystemControl unlock on jarvis2 15016191
./run.sh --magisk-31             # Use bundled Magisk v31.1 instead of v30.7
./run.sh --use-prebuilt-boot     # Use bundled pre-patched Magisk v31.1 init_boot (15016191)
./run.sh --launcher              # Install latest Sva Launcher & set as Home
./run.sh --launcher-restore      # Re-enable stock Google TV launcher & set as Home
./run.sh --list-profiles         # Print all profiles in assets/profiles.json
./run.sh --verify-files          # Offline SHA-256 verification of bundled native files
```

---

## Credits

* **[`chaitan3/ghostlock-coffey`](https://github.com/chaitan3/ghostlock-coffey)** — GhostLock ([CVE-2026-43499](https://nvd.nist.gov/vuln/detail/CVE-2026-43499)) port for the 2025 onn. 4K Plus (`coffey`).
* **[CyberMeowfia / IonStack (`NebuSec/CyberMeowfia`)](https://github.com/NebuSec/CyberMeowfia)** — original GhostLock futex PI use-after-free exploit.
* **[KernelSnitch (`isec-tugraz/KernelSnitch`)](https://github.com/isec-tugraz/KernelSnitch)** — heap-address timing side channel (Gruss et al., TU Graz).
* **[`firejackson1/yoc-14-root-unlock`](https://github.com/firejackson1/yoc-14-root-unlock)** — `YOC` Android 14 OP-TEE AVB unlock & Magisk root workflow and native binaries.
* **[`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root)** — 2026 onn. 4K Pro (`jarvis2`) OP-TEE AVB unlock & Magisk root workflow and native binaries.
* **[`openensemble/onn-4k-pro-unlock-root`](https://github.com/openensemble/onn-4k-pro-unlock-root)** — 2024 onn. 4K Pro V1 (`SNA` / `jarvis`) unlock & Magisk root workflow.
* **[`tlsnine/ONN-4K-Pro-Simple`](https://github.com/tlsnine/ONN-4K-Pro-Simple)** — `jarvis2` (`15016191`) app-only `ISystemControl` ROP -> `/dev/tee0` unlock (`ssmpoc-teewrite-sdk34.apk` / `ssmpoc-tee-sdk34.apk`), bundled Magisk v31.1 & prebuilt `new-boot-31.1.img`, and Sva Launcher automation.
* **[`clay-36/Sva-launcher`](https://github.com/clay-36/Sva-launcher)** — open-source Android TV launcher installed by `--launcher`.
* **[`topjohnwu/Magisk`](https://github.com/topjohnwu/Magisk)** — Magisk v30.7 / v31.1 boot/init_boot patching and `su`.

---

## Changelog

### 2026-12-20
* **Added optional `tlsnine/ONN-4K-Pro-Simple` features (with full credit):**
  * Bundled `ssmpoc-teewrite-sdk34.apk`, `ssmpoc-tee-sdk34.apk`, `Magisk-v31.1.apk`, and `new-boot-31.1.img` under `assets/external/` with SHA-256 verification in `assets/NATIVE_SHA256.json`.
  * Added `--jarvis2-app-unlock`, `--magisk-31`, `--use-prebuilt-boot`, `--launcher`, `--disable-stock-launcher`, and `--launcher-restore` CLI flags and matching GUI controls (`onn_core/extras_engine.py`, `onn_core/workflow.py`, `onn_ui/gui.py`).
* **Integrated `ghostlock-coffey` (`coffey` / 2025 onn. 4K Plus) temporary local root (`CVE-2026-43499`) `[UNTESTED]`:**
  * Vendored [`chaitan3/ghostlock-coffey`](https://github.com/chaitan3/ghostlock-coffey) source under `assets/native/ghostlock-coffey/`, added `assets/tools/build_ghostlock_coffey.sh` and GitHub Actions CI build (`.github/workflows/build-ghostlock.yml`), and bundled the SHA-256-verified `aarch64` binary (`assets/bin/arm64-v8a/ghostlock`).
  * Added `coffey-uro4-14` (`temp_root_profiles` in `assets/profiles.json`) with strict build (`URO4.260304.011.B1`) and kernel (`5.15.196-android14-11-g3d26c188ef7e-ab14657224`) validation in `onn_core/ghostlock_engine.py`.
  * Auto-routed `coffey` in `OnnMultiWorkflow.probe_device()` and `OnnMultiWorkflow.run_full_workflow()`, plus added `--ghostlock-coffey` CLI flags and a **GhostLock Temp Root (coffey)** GUI button.
  * Added unit tests in `tests/test_multi_workflow.py` and a **Credits** section in `README.md`.

### 2026-12-11
* **Marked `sna-16202347` (2024 onn. 4K Pro V1, `URO4.260304.092` / `16202347`) as community-tested on live hardware** (`assets/profiles.json`, `README.md`, `tests/test_multi_workflow.py`).
* **Added `yoc-16202347` profile (`YOC`, `URO4.260304.092` / `16202347`):**
  * Supports both slots (`_a` and `_b`, flagged as untested on hardware) on bootloader `01.01.260306.163417` using the bundled `unlock_once_yoc` binary.
  * Pinned to the verified official Google full OTA (`42c21c8ce5dec9c0b011afe40b810b4e55868d82.zip`) and native 64 MiB stock `boot.img` (`SHA-256: edffdfed7a6c5dc66f472f09a83c6a2e4125d68e24644efdd336c0f23f994c00`).
  * Updated CLI/GUI supported-profile displays and unit tests (`tests/test_multi_workflow.py`).

### 2026-12-01
* **Added experimental 2024 `SNA` / `jarvis` profiles (`15051976` and `16202347`), full `onn.` recognized-device catalog, and Windows GUI launcher (`run-windows.bat`).**
