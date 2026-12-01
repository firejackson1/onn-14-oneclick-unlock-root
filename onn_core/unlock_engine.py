"""Multi-device OP-TEE AVB unlock engine + universal read-only /dev/tee0 compatibility scanner."""
from __future__ import annotations

import hashlib
import json
import uuid

from .config import (
    ASSETS_DIR,
    IDENTITY_FIELDS,
    NATIVE_SHA256_PATH,
    READ_STATE_BIN,
    UNLOCKED_BOOT_PROPS,
    diagnose_mismatch,
    load_registry,
    match_external_model,
    match_supported_profile,
)
from .transport import (
    AdbDevice,
    StopError,
    redact_serial,
    require,
    save_json,
    sha256_file,
    utc_now,
)


def verify_packaged_files() -> dict[str, str]:
    """Verify every bundled binary and C source against assets/NATIVE_SHA256.json."""
    entries = json.loads(NATIVE_SHA256_PATH.read_text(encoding="utf-8"))
    verified: dict[str, str] = {}
    for rel_path, expected in entries.items():
        full = ASSETS_DIR / rel_path
        require(full.is_file(), f"Missing packaged file: {rel_path}")
        actual = sha256_file(full)
        require(
            actual == expected,
            f"Packaged file integrity check failed for {rel_path}: "
            f"expected {expected}, got {actual}",
        )
        verified[rel_path] = actual
    return verified


def identify_supported_device(
    device: AdbDevice,
    registry: dict | None = None,
    require_unlocked: bool = False,
) -> tuple[dict[str, str], dict]:
    """Identify and strictly validate a supported onn. device (`YOC`, `jarvis2` US/ROW, etc.)."""
    reg = registry or load_registry()
    props = device.getprops("identify")
    require(
        props.get("ro.gsid.image_running") != "1",
        "Device is running a DSU guest image; reboot to stock Android firmware first.",
    )

    prof = match_supported_profile(props, reg)
    if prof is None:
        raise StopError(diagnose_mismatch(props, reg))

    if require_unlocked:
        for key, val in UNLOCKED_BOOT_PROPS.items():
            require(
                props.get(key) == val,
                f"Post-reboot unlock property mismatch for {key}: "
                f"expected '{val}', got '{props.get(key, '')}'",
            )
        require(
            props.get("sys.boot_completed") == "1",
            "Android boot is not yet completed (sys.boot_completed != 1).",
        )

    binding = {k: props.get(k, "") for k in IDENTITY_FIELDS}
    if device.binding:
        for key in (
            "ro.product.device",
            "ro.serialno",
            "ro.build.fingerprint",
            "ro.bootloader",
            "ro.boot.slot_suffix",
        ):
            require(
                device.binding.get(key) == binding.get(key),
                f"Device identity changed mid-session for {key}",
            )
    device.binding = binding
    device.profile = prof
    return props, prof


def parse_native_events(text: str) -> list[dict]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    try:
        events = [json.loads(line) for line in lines]
    except (TypeError, ValueError) as exc:
        raise StopError("Malformed native TEE response; inspect receipts, do not retry.") from exc
    require(
        bool(events) and all(isinstance(row, dict) for row in events),
        "Unexpected native TEE response; inspect receipts, do not retry.",
    )
    return events


def parse_lock_state(text: str) -> int:
    rows = [ev for ev in parse_native_events(text) if ev.get("stage") == "lock_state"]
    require(
        len(rows) == 1
        and rows[0].get("rc") == 0
        and rows[0].get("ret") == "0x00000000"
        and type(rows[0].get("a")) is int
        and rows[0]["a"] in (0, 1),
        f"No valid trusted lock_state response: {text!r}",
    )
    return int(rows[0]["a"])


def read_trusted_lock_state(device: AdbDevice, registry: dict | None = None) -> tuple[int, str]:
    """Read-only AVB TA command 2 probe using verified read_state binary."""
    verify_packaged_files()
    identify_supported_device(device, registry=registry)
    boot = device.boot_id()
    remote = "/data/local/tmp/oe26-avb-read-" + uuid.uuid4().hex
    device.shell("mkdir-reader", "mkdir", "-m", "700", remote)
    try:
        device.push_checked(READ_STATE_BIN, remote + "/read_state")
        device.shell("chmod-reader", "chmod", "700", remote + "/read_state")
        result = device.shell("read-secure-state", remote + "/read_state", timeout=10, check=False)
        identify_supported_device(device, registry=registry)
        require(device.boot_id() == boot, "Kernel boot_id changed during trusted-state read.")
    finally:
        device.shell("remove-reader", "rm", "-f", remote + "/read_state", check=False)
        device.shell("remove-reader-dir", "rmdir", remote, check=False)

    require(
        result["returncode"] == 0 and not result["timed_out"],
        f"Trusted read_state failed (rc={result['returncode']}): {result['stderr'].strip()}",
    )
    return parse_lock_state(result["stdout"]), boot


def scan_any_device_compatibility(device: AdbDevice, registry: dict | None = None) -> dict:
    """Universal 100% read-only scanner for ANY connected onn. / Android TV device.

    Checks hardware properties, partition layout (init_boot vs boot), /dev/tee0 DAC
    permissions, and whether OP-TEE AVB TA `023f8f1a-292a-432b-8fc4-de8471358067`
    responds to read-only command 2 from `uid=2000` shell. Never writes anything.
    Saves a shareable serial-redacted JSON report in `work/`.
    """
    verify_packaged_files()
    reg = registry or load_registry()
    props = device.getprops("compat-getprop")
    matched_prof = match_supported_profile(props, reg)
    ext_model = match_external_model(props, reg)

    tee_ls = device.shell_raw("compat-tee-ls", "ls -lZ /dev/tee* 2>&1 || true", check=False)["stdout"].strip()
    by_name_ls = device.shell_raw(
        "compat-partitions",
        "ls -l /dev/block/by-name 2>/dev/null | grep -E 'init_boot|boot|vbmeta|misc' || true",
        check=False,
    )["stdout"].strip()

    abilist = props.get("ro.product.cpu.abilist", "")
    tee_probe: dict = {"attempted": False, "avb_ta_reachable_from_shell": False}

    if "armeabi-v7a" in abilist.split(","):
        remote = "/data/local/tmp/oe26-compat-read-" + uuid.uuid4().hex
        device.shell("compat-mkdir", "mkdir", "-m", "700", remote)
        try:
            device.push_checked(READ_STATE_BIN, remote + "/read_state")
            device.shell("compat-chmod", "chmod", "700", remote + "/read_state")
            res = device.shell("compat-read-state", remote + "/read_state", timeout=10, check=False)
            tee_probe["attempted"] = True
            tee_probe["returncode"] = res["returncode"]
            tee_probe["raw_events"] = [
                ln for ln in res["stdout"].splitlines() if ln.strip()
            ]
            if res["returncode"] == 0 and not res["timed_out"]:
                try:
                    st = parse_lock_state(res["stdout"])
                    tee_probe["avb_ta_reachable_from_shell"] = True
                    tee_probe["lock_state"] = st
                except StopError as err:
                    tee_probe["parse_error"] = str(err)
        finally:
            device.shell("compat-rm", "rm", "-f", remote + "/read_state", check=False)
            device.shell("compat-rmdir", "rmdir", remote, check=False)
    else:
        tee_probe["reason_skipped"] = f"armeabi-v7a not in ro.product.cpu.abilist ({abilist})"

    has_init_boot = "init_boot_a" in by_name_ls or "init_boot" in by_name_ls
    report = {
        "at": utc_now(),
        "read_only_scan": True,
        "write_invocations": 0,
        "supported_profile_match": matched_prof["id"] if matched_prof else None,
        "known_external_model": ext_model,
        "identity_redacted": {
            "device": props.get("ro.product.device", ""),
            "model": props.get("ro.product.model", ""),
            "brand": props.get("ro.product.brand", ""),
            "serial_redacted": redact_serial(props.get("ro.serialno", "")),
            "fingerprint": props.get("ro.build.fingerprint", ""),
            "build_incremental": props.get("ro.build.version.incremental", ""),
            "android_release": props.get("ro.build.version.release", ""),
            "security_patch": props.get("ro.build.version.security_patch", ""),
            "bootloader": props.get("ro.bootloader", ""),
            "slot_suffix": props.get("ro.boot.slot_suffix", ""),
            "abilist": abilist,
            "verifiedbootstate": props.get("ro.boot.verifiedbootstate", ""),
            "flash_locked": props.get("ro.boot.flash.locked", ""),
            "vbmeta_device_state": props.get("ro.boot.vbmeta.device_state", ""),
        },
        "tee_nodes": tee_ls,
        "optee_avb_probe": tee_probe,
        "partition_layout": {
            "has_init_boot": has_init_boot,
            "likely_magisk_target": "init_boot" if has_init_boot else "boot",
            "by_name_excerpt": by_name_ls.splitlines()[:20],
        },
    }
    report_path = device.s.path / "compatibility-report-redacted.json"
    save_json(report_path, report)
    report["report_file"] = str(report_path)
    return report


def unlock_avb_once(
    device: AdbDevice,
    accepted_data_loss: bool,
    registry: dict | None = None,
) -> dict:
    """Perform the single-shot AVB TA unlock write (1 -> 0) using the model's pinned binary."""
    require(
        accepted_data_loss,
        "Data loss acknowledgement required before unlocking (factory reset wipes all data).",
    )
    reg = registry or load_registry()
    verify_packaged_files()
    props, prof = identify_supported_device(device, registry=reg)
    state, boot = read_trusted_lock_state(device, registry=reg)

    if state == 0:
        result = {
            "at": utc_now(),
            "profile_id": prof["id"],
            "already_unlocked": True,
            "write_invocations": 0,
            "boot_id": boot,
            "next": "Reboot and verify orange/unlocked state; do not repeat unlock.",
        }
        save_json(device.s.path / "unlock-result.json", result)
        return result

    require(
        props.get("ro.boot.flash.locked") == "1"
        and props.get("ro.boot.verifiedbootstate") == "green",
        "Locked baseline mismatch (expected flash.locked=1 and verifiedbootstate=green).",
    )

    serial_hash = hashlib.sha256(props["ro.serialno"].encode("utf-8")).hexdigest()
    attempt_path = device.s.work / "devices" / serial_hash / "unlock-attempt.json"
    require(
        not attempt_path.exists(),
        f"An unlock attempt record already exists at {attempt_path}. "
        "Preserve it and inspect receipts; never replay an unlock attempt blindly.",
    )

    writer_bin = ASSETS_DIR / prof["unlock_binary"]
    require(writer_bin.is_file(), f"Missing unlock binary for {prof['id']}: {writer_bin}")

    remote = "/data/local/tmp/oe26-avb-" + uuid.uuid4().hex
    device.shell("mkdir-writer", "mkdir", "-m", "700", remote)
    device.push_checked(writer_bin, remote + "/unlock_once")
    device.shell("chmod-writer", "chmod", "700", remote + "/unlock_once")

    identify_supported_device(device, registry=reg)
    require(device.boot_id() == boot, "Boot ID changed before unlock write; aborting.")

    save_json(
        attempt_path,
        {
            "at": utc_now(),
            "profile_id": prof["id"],
            "unlock_binary": prof["unlock_binary"],
            "binding": device.binding,
            "boot_id": boot,
            "session": str(device.s.path),
            "remote": remote,
            "max_write_invocations": 1,
            "automatic_retry": False,
        },
        exclusive=True,
    )

    args = [
        remote + "/unlock_once",
        "--unlock-once",
        props["ro.serialno"],
        prof["fingerprint"],
        prof["bootloader"],
        device.binding["ro.boot.slot_suffix"],
        boot,
        remote + "/attempt-consumed",
    ]
    result = device.shell("unlock-once", *args, timeout=15, check=False)
    save_json(device.s.path / "unlock-execution.json", result)

    # Re-confirm identity and remove the remote writer binary immediately
    identify_supported_device(device, registry=reg)
    device.shell("remove-writer", "rm", "-f", remote + "/unlock_once", check=False)

    require(
        result["returncode"] == 0 and not result["timed_out"],
        f"Unlock execution uncertain or failed (rc={result['returncode']}). "
        f"Do NOT rerun automatically; inspect {device.s.path}.",
    )

    events = parse_native_events(result["stdout"])
    finish = [e for e in events if e.get("stage") == "finished"]
    require(
        len(finish) == 1
        and finish[0].get("outcome") == 0
        and finish[0].get("write_invocations") == 1,
        f"Unlock completion proof failed: {finish}",
    )

    # Independent read-only verification on the same boot
    new_state, post_boot = read_trusted_lock_state(device, registry=reg)
    require(post_boot == boot, "Kernel boot_id changed after unlock write.")
    require(new_state == 0, f"Independent readback expected lock_state=0, got {new_state}.")

    summary = {
        "at": utc_now(),
        "profile_id": prof["id"],
        "already_unlocked": False,
        "unlocked_in_tee": True,
        "write_invocations": 1,
        "reboot_invocations": 0,
        "boot_id": boot,
        "secure_lock_state": new_state,
        "binding": device.binding,
    }
    save_json(device.s.path / "unlock-result.json", summary)
    return summary


def verify_post_reboot_unlock(device: AdbDevice, registry: dict | None = None) -> dict:
    """Post-reboot read-only proof: orange/unlocked Android props + TEE lock_state == 0."""
    reg = registry or load_registry()
    props, prof = identify_supported_device(device, registry=reg, require_unlocked=True)
    state, boot = read_trusted_lock_state(device, registry=reg)
    require(state == 0, f"Secure AVB unlock not proved on current boot (state={state}).")
    result = {
        "at": utc_now(),
        "profile_id": prof["id"],
        "binding": device.binding,
        "boot_id": boot,
        "secure_lock_state": state,
        "unlocked_on_current_boot": True,
        "boot_properties": {k: props.get(k, "") for k in UNLOCKED_BOOT_PROPS},
        "boot_completed": props.get("sys.boot_completed", ""),
        "write_invocations": 0,
        "reboot_invocations": 0,
    }
    save_json(device.s.path / "verify-result.json", result)
    return result
