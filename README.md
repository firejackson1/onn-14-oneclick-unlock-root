# Walmart `onn.` Android 14 Multi-Device Unlock & Root Wizard (`UNTESTED`)

> [!WARNING]
> **UNTESTED UNIFIED WRAPPER:** This repository combines the SHA-256-verified native binaries and OTA/Magisk workflows from [`firejackson1/yoc-14-root-unlock`](https://github.com/firejackson1/yoc-14-root-unlock) and [`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root) into a single Linux GUI & CLI app. While the underlying native helpers were verified in their respective upstream repositories, **this unified multi-device wrapper itself has NOT yet been executed end-to-end on live hardware.** Use at your own risk, or refer to each model's upstream guide.

---

## Supported Models (Auto-Detected)

All supported models use the same direct **OP-TEE AVB Trusted Application** (`023f8f1a-292a-432b-8fc4-de8471358067`) unlock over `/dev/tee0` from an ordinary ADB shell (`uid=2000`), followed by **HTTP range extraction** of the exact stock partition from Google's signed OTA, **on-device Magisk v30.7 (`armeabi-v7a`) patching**, and **userspace Recovery `fastbootd` flashing**:

| Model | Codename | Serial Prefix | Pinned Android 14 Build | Bootloader | Supported Slots | Flash Target |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **onn. 4K Streaming Box (US)** | `YOC` | `GUSA` | `URO4.260304.011.B1` (`15051976`) | `01.01.260306.163417` | `_a` | `boot_a` (64 MiB) |
| **2026 onn. 4K Pro (US)** | `jarvis2` | `JUSA` | `URO3.260203.035.A1` (`15640252`) | `01.01.260525.135322` | `_a`, `_b` | `init_boot_a` / `init_boot_b` (8 MiB) |
| **2026 onn. 4K Pro (Canada / ROW)** | `jarvis2` | `JCA` | `URO3.260203.009.A2` (`15016191`) | `01.01.260304.134947` | `_a` *(reported)*, `_b` *(unverified)* | `init_boot_a` / `init_boot_b` (8 MiB, US `15640252` patch source) |

> [!NOTE]
> * **2024 onn. 4K Pro (`jarvis` / `SNA` — Earlier Model):** Automatically detected and blocked from `jarvis2`/`YOC` writes, with a direct pointer to [`openensemble/onn-4k-pro-unlock-root`](https://github.com/openensemble/onn-4k-pro-unlock-root).
> * **Cable-free `jarvis2` rooting:** This tool flashes `init_boot` over USB Recovery `fastbootd`. If you do not have a USB data cable for the 2026 4K Pro, use the network DSU workflow in [`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root).

---

## Universal Compatibility Scanner (Other `onn.` Models)

Have a **2025 onn. 4K Plus**, **onn. FHD Streaming Stick**, **2024 `jarvis/SNA`**, or a newer firmware build?

Click **`Scan Any onn. Compatibility (Read-Only)`** in the GUI (or run `./run.sh --scan-compat`) to perform a **100% read-only probe** (zero writes):

1. Captures device codename, build fingerprint, bootloader, active slot, and ABI list (with your hardware serial automatically redacted).
2. Inspects `/dev/tee*` permissions and tests whether OP-TEE AVB TA `023f8f1a-292a-432b-8fc4-de8471358067` responds to read-only command `2` (`read_state`) from ADB shell.
3. Detects whether the device uses `init_boot` or `boot` for its generic ramdisk.
4. Saves a shareable `compatibility-report-redacted.json` inside `work/` so new models can be added safely to [`assets/profiles.json`](assets/profiles.json).

---

## Quick Start on Linux

1. **Clone and run the one-step Linux setup** (installs `adb`, `fastboot`, `python3-tk`, USB `udev` rules for `18d1:4ee0` / `18d1:4ee7`, verifies all 8 bundled file hashes, and creates a Desktop icon):

   ```bash
   git clone https://github.com/firejackson1/onn-14-oneclick-unlock-root.git
   cd onn-14-oneclick-unlock-root
   chmod +x install-linux.sh run.sh
   ./install-linux.sh
   ```

2. **Enable USB Debugging on your TV:**
   * **Settings → System → About** → click **Android TV OS build** 7 times.
   * **Settings → System → Developer options** → enable **USB debugging**.
   * Connect the box to your Linux PC with a USB data cable and approve **"Allow USB debugging?"** on your TV.

3. **Launch the app** (double-click the Desktop shortcut, or run from a terminal):

   ```bash
   ./run.sh                  # Graphical Tkinter wizard (falls back to CLI if headless)
   ./run.sh --cli            # Force interactive terminal wizard
   ./run.sh --check-only     # Read-only status probe of a supported YOC / jarvis2
   ./run.sh --scan-compat    # Read-only /dev/tee0 compatibility scan on ANY device
   ./run.sh --list-profiles  # Print all pinned profiles as JSON
   ./run.sh --verify-files   # Offline SHA-256 check of bundled binaries & C sources
   ```

---

## Safety Architecture

* **Zero external `pip` dependencies** — pure Python 3.10+ standard library.
* **Strict identity & hash pinning** — verifies all 8 files in [`assets/NATIVE_SHA256.json`](assets/NATIVE_SHA256.json) before touching any device, binds hardware serial + fingerprint + bootloader + active slot across reboots, and checks `boot_id` before and after TEE calls.
* **Single-write discipline** — exclusive host (`work/devices/<serial-sha256>/unlock-attempt.json`) and on-device (`/data/local/tmp/oe26-avb-.../attempt-consumed`) attempt markers; never auto-retries a failed write or flash; never invokes `adb reboot bootloader`.
* **Resumable 8-stage state machine** — safe to close and re-open at any checkpoint; passive probes never invoke `su` (avoiding Magisk's 10-second auto-deny).
* **Optional background OTA blocker** — offers to set Android's standard `ota_disable_automatic_update=1` preference after root verification so background updates don't overwrite your rooted partition.

---

## Credits & Upstream Sources

* [`firejackson1/yoc-14-root-unlock`](https://github.com/firejackson1/yoc-14-root-unlock) — `YOC` direct AVB unlock, OTA range extractor, boot inspector, and root procedure
* [`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root) — `jarvis2` (US & Canada/ROW) direct AVB unlock protocol and safety orchestration
* [`openensemble/onn-4k-pro-unlock-root`](https://github.com/openensemble/onn-4k-pro-unlock-root) — 2024 `jarvis/SNA` OP-TEE AVB research
* [Magisk v30.7](https://github.com/topjohnwu/Magisk/releases/tag/v30.7) (GPL-3.0) — downloaded directly from official GitHub releases at runtime (not redistributed here)
