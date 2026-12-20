"""Resumable multi-device 8-stage workflow coordinator for GUI and CLI."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from .config import (
    ASSETS_DIR,
    CACHE_DIR,
    UNLOCKED_BOOT_PROPS,
    WORK_DIR,
    load_registry,
    match_supported_profile,
    match_temp_root_profile,
)
from .extras_engine import (
    install_sva_launcher,
    restore_stock_launcher,
    unlock_jarvis2_via_app,
)
from .ghostlock_engine import run_ghostlock_on_device, validate_coffey_device
from .root_engine import (
    ensure_magisk_apk,
    ensure_stock_partition_image,
    flash_partition_via_fastbootd,
    grant_shell_superuser,
    install_magisk_and_patch_partition,
    install_udev_rules_linux,
    launch_magisk_foreground,
    run_verification_battery,
    set_automatic_ota_updates_disabled,
    udev_rules_installed,
)
from .transport import (
    AdbDevice,
    Session,
    StopError,
    adb_connect,
    find_tool,
    list_adb_devices,
    require,
    sha256_file,
)
from .unlock_engine import (
    identify_supported_device,
    read_trusted_lock_state,
    scan_any_device_compatibility,
    unlock_avb_once,
    verify_packaged_files,
    verify_post_reboot_unlock,
)

STAGES: list[tuple[str, str]] = [
    ("preflight", "1. Host Preflight & Binary Integrity"),
    ("detect", "2. Auto-Detect Model & Active Slot"),
    ("unlock", "3. Direct OP-TEE AVB Unlock"),
    ("factory_reset", "4. Post-Unlock Setup & Reconnect"),
    ("stock_img", "5. Fetch & Verify Stock Partition Image"),
    ("patch_img", "6. Install Magisk v30.7 & Patch Image"),
    ("flash_img", "7. Flash Active Slot via USB Fastbootd"),
    ("finish_root", "8. Magisk Setup, Shell Grant & Verify"),
]


@dataclass
class DeviceProbe:
    target: str
    profile_id: str
    profile_name: str
    serial: str
    device: str
    fingerprint: str
    bootloader: str
    slot: str
    target_partition: str
    verified_boot_state: str
    flash_locked: str
    vbmeta_state: str
    tee_lock_state: int
    magisk_installed: bool
    su_binary_present: bool
    recommended_stage: str
    summary: str


@dataclass
class WorkflowCallbacks:
    log: Callable[[str], None]
    set_stage: Callable[[str, str], None]
    confirm: Callable[[str, str], bool]
    pause: Callable[[str, str], bool]
    is_cancelled: Callable[[], bool] = field(default=lambda: False)


class OnnMultiWorkflow:
    """Resumable multi-device coordinator supporting YOC, jarvis2 US, jarvis2 ROW, and universal scan."""

    def __init__(
        self,
        callbacks: WorkflowCallbacks,
        adb_override: str | None = None,
        fastboot_override: str | None = None,
        prefer_gui_auth: bool = False,
    ) -> None:
        self.cb = callbacks
        self.adb_path = find_tool("adb", adb_override)
        self.fastboot_path = find_tool("fastboot", fastboot_override)
        self.prefer_gui_auth = prefer_gui_auth
        self.registry = load_registry()

    def _check_cancel(self) -> None:
        if self.cb.is_cancelled():
            raise StopError("Cancelled by user.")

    def check_host_tools(self) -> dict:
        verified = verify_packaged_files()
        return {
            "adb": self.adb_path,
            "fastboot": self.fastboot_path,
            "udev_ok": udev_rules_installed(),
            "packaged_files_verified": len(verified),
            "supported_profiles": [p["id"] for p in self.registry["supported_profiles"]],
        }

    def scan_compatibility(self, target: str) -> dict:
        """Run a 100% read-only compatibility scan on ANY connected Android TV device."""
        require(bool(self.adb_path), "adb not found in PATH.")
        session = Session(WORK_DIR, "compat-scan", logger=self.cb.log)
        device = AdbDevice(session, target, self.adb_path)
        return scan_any_device_compatibility(device, registry=self.registry)

    def run_ghostlock_coffey(
        self,
        target: str,
        mode: str = "cred",
        attempts: int = 6,
        max_retries: int = 3,
        spawn_shell: bool = False,
    ) -> dict:
        """Run GhostLock (CVE-2026-43499) temporary root on a coffey (onn. 4K Plus) device."""
        require(bool(self.adb_path), "adb not found in PATH.")
        session = Session(WORK_DIR, "ghostlock-coffey", logger=self.cb.log)
        device = AdbDevice(session, target, self.adb_path)

        def _wait_reconnect(cur_target: str, serial: str) -> AdbDevice:
            reconn = self.wait_for_adb_reconnect(cur_target, serial, expect_orange=False, timeout_seconds=180)
            return AdbDevice(session, reconn, self.adb_path)

        return run_ghostlock_on_device(
            device,
            mode=mode,
            attempts=attempts,
            max_retries=max_retries,
            spawn_shell=spawn_shell,
            on_log=self.cb.log,
            wait_reconnect=_wait_reconnect,
            registry=self.registry,
        )

    def install_launcher(self, target: str, disable_stock: bool = False) -> dict:
        """Download, install, and set Sva Launcher as Home (optionally disabling stock)."""
        require(bool(self.adb_path), "adb not found in PATH.")
        session = Session(WORK_DIR, "sva-launcher", logger=self.cb.log)
        device = AdbDevice(session, target, self.adb_path)
        return install_sva_launcher(device, disable_stock=disable_stock, on_log=self.cb.log)

    def restore_launcher(self, target: str) -> dict:
        """Re-enable the stock Google TV launcher and set it as Home."""
        require(bool(self.adb_path), "adb not found in PATH.")
        session = Session(WORK_DIR, "restore-launcher", logger=self.cb.log)
        device = AdbDevice(session, target, self.adb_path)
        return restore_stock_launcher(device, on_log=self.cb.log)

    def probe_device(self, target: str) -> DeviceProbe:
        """Read-only probe of a supported onn. model (`YOC`, `jarvis2`, `SNA`, `coffey`)."""
        require(bool(self.adb_path), "adb not found in PATH.")
        session = Session(WORK_DIR, "probe", logger=self.cb.log)
        device = AdbDevice(session, target, self.adb_path)
        props = device.getprops("probe-identify")
        if match_supported_profile(props, self.registry) is None:
            temp_prof = match_temp_root_profile(props, self.registry)
            if temp_prof is not None:
                c_props, c_prof, _warnings = validate_coffey_device(
                    device, registry=self.registry, strict_version=True
                )
                return DeviceProbe(
                    target=target,
                    profile_id=c_prof["id"],
                    profile_name=c_prof["name"],
                    serial=c_props.get("ro.serialno", ""),
                    device=c_props.get("ro.product.device", ""),
                    fingerprint=c_props.get("ro.build.fingerprint", ""),
                    bootloader=c_props.get("ro.bootloader", ""),
                    slot=c_props.get("ro.boot.slot_suffix", ""),
                    target_partition="temporary-root (locked bootloader)",
                    verified_boot_state=c_props.get("ro.boot.verifiedbootstate", ""),
                    flash_locked=c_props.get("ro.boot.flash.locked", ""),
                    vbmeta_state=c_props.get("ro.boot.vbmeta.device_state", ""),
                    tee_lock_state=1,
                    magisk_installed=False,
                    su_binary_present=False,
                    recommended_stage="ghostlock",
                    summary=(
                        f"Matched {c_prof['name']} on build {c_props.get('ro.build.id', '')}. "
                        "Ready for GhostLock temporary root (CVE-2026-43499, untested in this wrapper)."
                    ),
                )

        props, prof = identify_supported_device(device, registry=self.registry)
        tee_state, _boot = read_trusted_lock_state(device, registry=self.registry)

        magisk_pkg = self.registry["magisk"]["package"]
        pkg_res = device.shell_raw("check-magisk-pkg", f"pm path {magisk_pkg}", check=False)
        magisk_installed = pkg_res["returncode"] == 0 and "package:" in pkg_res["stdout"]

        su_res = device.shell_raw(
            "check-su-path",
            "test -x /system_ext/bin/su -o -x /debug_ramdisk/su && echo YES || echo NO",
            check=False,
        )
        su_present = "YES" in su_res["stdout"]

        vbs = props.get("ro.boot.verifiedbootstate", "")
        fl = props.get("ro.boot.flash.locked", "")
        vbmeta = props.get("ro.boot.vbmeta.device_state", "")
        slot = props.get("ro.boot.slot_suffix", "")
        target_part = f"{prof['root_partition_base']}{slot}"

        is_orange = (
            vbs == UNLOCKED_BOOT_PROPS["ro.boot.verifiedbootstate"]
            and fl == UNLOCKED_BOOT_PROPS["ro.boot.flash.locked"]
            and vbmeta == UNLOCKED_BOOT_PROPS["ro.boot.vbmeta.device_state"]
        )

        if tee_state == 1:
            rec = "unlock"
            summary = f"Locked (green, TEE=1). Ready for AVB unlock on {prof['name']}."
        elif tee_state == 0 and not is_orange:
            rec = "factory_reset"
            summary = "TEE state is 0; reboot and complete Android recovery setup to enter orange state."
        elif tee_state == 0 and is_orange and su_present:
            rec = "finish_root"
            summary = f"Unlocked (orange) and su binary detected. Ready for verification on {target_part}."
        else:
            rec = "stock_img"
            summary = f"Unlocked (orange, TEE=0). Ready to prepare and flash {target_part}."

        return DeviceProbe(
            target=target,
            profile_id=prof["id"],
            profile_name=prof["name"],
            serial=props.get("ro.serialno", ""),
            device=props.get("ro.product.device", ""),
            fingerprint=props.get("ro.build.fingerprint", ""),
            bootloader=props.get("ro.bootloader", ""),
            slot=slot,
            target_partition=target_part,
            verified_boot_state=vbs,
            flash_locked=fl,
            vbmeta_state=vbmeta,
            tee_lock_state=tee_state,
            magisk_installed=magisk_installed,
            su_binary_present=su_present,
            recommended_stage=rec,
            summary=summary,
        )

    def wait_for_adb_reconnect(
        self,
        original_target: str,
        expected_serial: str,
        expect_orange: bool = False,
        timeout_seconds: int = 900,
    ) -> str:
        is_wifi = ":" in original_target
        deadline = time.monotonic() + timeout_seconds
        last_log = 0.0
        while time.monotonic() < deadline:
            self._check_cancel()
            if is_wifi:
                adb_connect(self.adb_path, original_target)
            devices = list_adb_devices(self.adb_path)
            candidates = [s for s, st in devices if st == "device"]
            ordered = (
                [original_target] + [c for c in candidates if c != original_target]
                if original_target in candidates
                else candidates
            )
            for cand in ordered:
                try:
                    probe_sess = Session(WORK_DIR, "wait-probe")
                    dev = AdbDevice(probe_sess, cand, self.adb_path)
                    props, _prof = identify_supported_device(
                        dev, registry=self.registry, require_unlocked=expect_orange
                    )
                    if props.get("ro.serialno") == expected_serial and props.get("sys.boot_completed") == "1":
                        return cand
                except StopError:
                    continue
            now = time.monotonic()
            if now - last_log >= 10:
                self.cb.log(f"Waiting for device ({expected_serial}) to reconnect over ADB...")
                last_log = now
            time.sleep(3.0)
        raise StopError("Timed out waiting for device to reconnect over ADB.")

    def run_full_workflow(
        self,
        initial_target: str,
        app_unlock: bool = False,
        magisk_version: str = "30.7",
        use_prebuilt_boot: bool = False,
    ) -> dict:
        session = Session(WORK_DIR, "oneclick", logger=self.cb.log)
        self.cb.log(f"Session receipts directory: {session.path}")

        # Stage 1: Preflight
        self.cb.set_stage("preflight", "running")
        self._check_cancel()
        require(bool(self.adb_path), "adb not found. Run ./install-linux.sh or install android-tools-adb.")
        require(bool(self.fastboot_path), "fastboot not found. Run ./install-linux.sh or install android-tools-fastboot.")
        verified = verify_packaged_files()
        self.cb.log(f"Verified {len(verified)} packaged files against NATIVE_SHA256.json.")

        if not udev_rules_installed():
            if self.cb.confirm(
                "Install Linux USB udev rules?",
                "Fastbootd requires USB access for IDs 18d1:4ee0 and 18d1:4ee7.\n\n"
                "Install /etc/udev/rules.d/51-onn-fastboot.rules now?",
            ):
                ok, msg = install_udev_rules_linux(prefer_gui_auth=self.prefer_gui_auth)
                self.cb.log(msg)
                require(ok, f"Failed to install udev rules: {msg}")
        self.cb.set_stage("preflight", "done")

        # Stage 2: Detect Model & Slot
        self.cb.set_stage("detect", "running")
        self._check_cancel()
        target = initial_target
        device = AdbDevice(session, target, self.adb_path)
        raw_props = device.getprops("detect-model")
        if match_supported_profile(raw_props, self.registry) is None:
            temp_prof = match_temp_root_profile(raw_props, self.registry)
            if temp_prof is not None:
                c_props, c_prof, _warnings = validate_coffey_device(
                    device, registry=self.registry, strict_version=True
                )
                self.cb.log(
                    f"Matched temp-root profile [{c_prof['id']}]: {c_prof['name']} | "
                    f"build={c_props.get('ro.build.id', '')}"
                )
                self.cb.set_stage("detect", "done")
                accepted = self.cb.confirm(
                    "Confirm GhostLock Temporary Root (coffey)",
                    f"Model: {c_prof['name']}\n"
                    f"Build: {c_props.get('ro.build.id', '')}\n\n"
                    "This uses GhostLock (CVE-2026-43499) to grant temporary root + permissive SELinux "
                    "on a locked bootloader (does not unlock the bootloader or flash Magisk).\n"
                    "Probabilistic UAF: may take multiple rounds or reboot mid-run.\n\n"
                    "Proceed?",
                )
                require(accepted, "User declined GhostLock temporary root confirmation.")
                res = self.run_ghostlock_coffey(target, mode="cred", attempts=6, spawn_shell=False)
                self.cb.set_stage("finish_root", "done")
                return res

        probe = self.probe_device(target)
        _props, prof = identify_supported_device(device, registry=self.registry)

        self.cb.log(
            f"Matched profile [{prof['id']}]: {prof['name']} | serial={probe.serial} | "
            f"slot={probe.slot} | target={probe.target_partition} | TEE={probe.tee_lock_state}"
        )
        if probe.slot in prof.get("unverified_slots", []):
            proceed_slot = self.cb.confirm(
                "Unverified Slot Notice",
                f"Model {prof['name']} is active on slot {probe.slot}.\n"
                "This slot has not been independently verified on hardware for this regional build.\n\n"
                "Continue anyway?",
            )
            require(proceed_slot, "Stopped on unverified slot confirmation.")

        if prof.get("foreign_source_warning"):
            proceed_row = self.cb.confirm(
                "Model / Firmware Notice",
                f"{prof['foreign_source_warning']}\n\nContinue?",
            )
            require(proceed_row, "Stopped on model notice confirmation.")

        self.cb.set_stage("detect", "done")

        # Stage 3: Unlock
        if probe.recommended_stage == "unlock":
            self.cb.set_stage("unlock", "waiting")
            accepted = self.cb.confirm(
                "Confirm AVB Unlock (Data Reset Required)",
                f"Model:  {prof['name']} ({probe.serial})\n"
                f"Build:  {probe.fingerprint}\n"
                f"Slot:   {probe.slot}\n\n"
                "Unlocking sets the OP-TEE AVB state to unlocked (0).\n"
                "The next restart performs a mandatory Android factory reset, clearing user apps and data.\n\n"
                "Proceed with the single-shot AVB unlock?",
            )
            require(accepted, "User declined unlock confirmation; stopping.")
            self.cb.set_stage("unlock", "running")
            if app_unlock and prof.get("app_unlock_teewrite_apk"):
                unlock_res = unlock_jarvis2_via_app(device, prof, on_log=self.cb.log)
                self.cb.log(f"App-based AVB unlock completed ({unlock_res['stage5']}).")
            else:
                if app_unlock and not prof.get("app_unlock_teewrite_apk"):
                    self.cb.log(
                        f"Note: --jarvis2-app-unlock is only for jarvis2 15016191; using standard OP-TEE unlock for {prof['id']}."
                    )
                unlock_res = unlock_avb_once(device, accepted_data_loss=True, registry=self.registry)
                self.cb.log(f"AVB unlock completed (write_invocations={unlock_res['write_invocations']}).")
            self.cb.set_stage("unlock", "done")
            need_reset = True
        else:
            self.cb.log("Skipping AVB unlock write (TEE state is already 0).")
            self.cb.set_stage("unlock", "skipped")
            need_reset = probe.recommended_stage == "factory_reset"

        # Stage 4: Post-Unlock Reset & Reconnect
        if need_reset:
            self.cb.set_stage("factory_reset", "waiting")
            if self.cb.confirm(
                "Restart device now?",
                "Click Yes to run `adb reboot` now so Android Recovery can complete the reset "
                "(or No to power-cycle manually).",
            ):
                device.call("manual-unlock-reboot", "reboot", timeout=15, check=False)

            cont = self.cb.pause(
                "TV Checkpoint: Complete Setup & Re-enable USB Debugging",
                "On your TV:\n"
                "1. Confirm the factory reset in Android Recovery if prompted.\n"
                "2. Complete initial Android TV setup and network connection.\n"
                "3. Re-enable Settings → System → Developer options → USB debugging.\n"
                "4. Approve 'Allow USB debugging?' on the TV.\n\n"
                "Click Continue once ADB is authorized.",
            )
            require(cont, "Paused at post-unlock setup checkpoint. Re-run anytime to resume.")
            self.cb.set_stage("factory_reset", "running")
            target = self.wait_for_adb_reconnect(target, probe.serial, expect_orange=True)
            device = AdbDevice(session, target, self.adb_path)
            verify_post_reboot_unlock(device, registry=self.registry)
            self.cb.log(f"Verified unlocked-orange boot state on {target}.")
            self.cb.set_stage("factory_reset", "done")
        else:
            verify_post_reboot_unlock(device, registry=self.registry)
            self.cb.log("Verified unlocked-orange boot state on current boot.")
            self.cb.set_stage("factory_reset", "skipped")

        magisk_cfg = (
            self.registry["magisk_31"]
            if magisk_version == "31.1" and "magisk_31" in self.registry
            else self.registry["magisk"]
        )

        # Stage 5 & 6: Fetch/Verify Stock Image + Magisk Patch (or Prebuilt 31.1 for jarvis2 15016191)
        if use_prebuilt_boot and prof.get("prebuilt_boot_31_1"):
            self.cb.set_stage("stock_img", "skipped")
            self.cb.set_stage("patch_img", "running")
            self._check_cancel()
            prebuilt_path = ASSETS_DIR / prof["prebuilt_boot_31_1"]
            expected_prebuilt = prof["prebuilt_boot_31_1_sha256"]
            require(prebuilt_path.is_file(), f"Missing prebuilt boot image: {prebuilt_path}")
            actual_prebuilt = sha256_file(prebuilt_path)
            require(
                actual_prebuilt == expected_prebuilt,
                f"Prebuilt boot SHA-256 mismatch: expected {expected_prebuilt}, got {actual_prebuilt}",
            )
            magisk_cfg = self.registry.get("magisk_31", magisk_cfg)
            magisk_apk = ensure_magisk_apk(session, magisk_cfg, CACHE_DIR)
            device.call("install-magisk-31", "install", "-r", str(magisk_apk), timeout=60)
            patched_img, patched_sha = prebuilt_path, actual_prebuilt
            self.cb.log(f"Using verified prebuilt Magisk v31.1 image ({patched_sha[:16]}...).")
            self.cb.set_stage("patch_img", "done")
        else:
            self.cb.set_stage("stock_img", "running")
            self._check_cancel()
            stock_img = ensure_stock_partition_image(session, prof, CACHE_DIR)
            self.cb.set_stage("stock_img", "done")

            self.cb.set_stage("patch_img", "running")
            self._check_cancel()
            patched_img, patched_sha = install_magisk_and_patch_partition(
                device, prof, magisk_cfg, stock_img, CACHE_DIR
            )
            self.cb.set_stage("patch_img", "done")

        # Stage 7: Flash Active Slot via USB Fastbootd
        skip_flash = False
        if probe.su_binary_present:
            skip_flash = self.cb.confirm(
                "su binary already present — skip Fastbootd flash?",
                f"A `su` binary is already mounted on this {probe.device}.\n\n"
                f"Click Yes to skip flashing `{probe.target_partition}` and go straight to verification.\n"
                "Click No to flash the newly verified patched image via Fastbootd.",
            )

        if skip_flash:
            self.cb.set_stage("flash_img", "skipped")
        else:
            self.cb.set_stage("flash_img", "waiting")
            ok_flash = self.cb.confirm(
                f"Confirm USB Fastbootd Flash ({probe.target_partition})",
                f"Model:     {prof['name']}\n"
                f"Partition: {probe.target_partition} ({prof['stock_partition_size'] // (1024 * 1024)} MiB)\n"
                f"SHA-256:   {patched_sha}\n\n"
                f"USB Note:  {prof['usb_cable_note']}\n\n"
                f"Reboot into userspace Fastbootd and flash `{probe.target_partition}` now?",
            )
            require(ok_flash, "Cancelled before Fastbootd flash.")
            self.cb.set_stage("flash_img", "running")
            flash_partition_via_fastbootd(
                device,
                prof,
                self.fastboot_path,
                patched_img,
                patched_sha,
                on_wait=self.cb.log,
            )
            self.cb.log("Waiting for Android TV to finish restarting...")
            time.sleep(10)
            target = self.wait_for_adb_reconnect(target, probe.serial, expect_orange=True)
            device = AdbDevice(session, target, self.adb_path)
            identify_supported_device(device, registry=self.registry, require_unlocked=True)
            self.cb.set_stage("flash_img", "done")

        # Stage 8: Magisk Setup, Shell Grant & Verification
        self.cb.set_stage("finish_root", "running")
        self._check_cancel()
        magisk_pkg = magisk_cfg["package"]

        su_mounted = (
            "YES"
            in device.shell_raw(
                "check-su-mounted",
                "test -x /system_ext/bin/su -o -x /debug_ramdisk/su && echo YES || echo NO",
                check=False,
            )["stdout"]
        )
        if not su_mounted:
            self.cb.set_stage("finish_root", "waiting")
            launch_magisk_foreground(device, magisk_pkg)
            cont = self.cb.pause(
                "TV Checkpoint: Confirm Magisk Additional Setup",
                "Magisk has been launched on your TV.\n\n"
                "1. Select OK on 'Requires additional setup' to allow Magisk to populate /data/adb/magisk and restart.\n"
                "   (If not visible, open Settings → Apps → See all apps → Magisk → Open.)\n"
                "2. Wait for Android TV to finish restarting.\n\n"
                "Click Continue once the home screen returns.",
            )
            require(cont, "Paused at Magisk setup checkpoint. Re-run anytime to resume.")
            self.cb.set_stage("finish_root", "running")
            target = self.wait_for_adb_reconnect(target, probe.serial, expect_orange=True)
            device = AdbDevice(session, target, self.adb_path)
            identify_supported_device(device, registry=self.registry, require_unlocked=True)

        granted = grant_shell_superuser(device, magisk_pkg)
        if not granted:
            self.cb.set_stage("finish_root", "waiting")
            retry = self.cb.pause(
                "Approve Shell in Magisk Superuser",
                "On your TV:\n"
                "1. Open Magisk → Superuser tab.\n"
                "2. If '[SharedUID] Shell' is denied, open it → Revoke → confirm.\n"
                "3. Keep Magisk in the foreground and click Continue to re-send the request.",
            )
            require(retry, "Paused before Shell superuser verification.")
            self.cb.set_stage("finish_root", "running")
            granted = grant_shell_superuser(device, magisk_pkg)
            require(granted, "Shell superuser (`su -c id`) was not granted.")

        verify_res = run_verification_battery(
            device,
            prof,
            expected_patched_sha256=None if skip_flash else patched_sha,
        )

        if self.cb.confirm(
            "Disable Automatic System Updates? (Recommended)",
            "Set Android's `ota_disable_automatic_update=1` preference so background OTAs "
            f"do not overwrite `{probe.target_partition}`?\n\n"
            "(Manual system updates and Play Store app updates remain available.)",
        ):
            set_automatic_ota_updates_disabled(device, disabled=True)
            verify_res["automatic_ota_disabled"] = True
            self.cb.log("Automatic background OTA updates disabled (`ota_disable_automatic_update=1`).")

        self.cb.log(f"ALL CHECKS PASSED on {prof['name']} ({probe.target_partition})!")
        self.cb.log(f"Receipts saved in: {session.path}")
        self.cb.set_stage("finish_root", "done")
        return verify_res
