"""Multi-device profile registry, paths, and constants."""
from __future__ import annotations

import json
import re
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = APP_ROOT / "assets"
WORK_DIR = APP_ROOT / "work"
CACHE_DIR = APP_ROOT / "cache"

PROFILES_PATH = ASSETS_DIR / "profiles.json"
NATIVE_SHA256_PATH = ASSETS_DIR / "NATIVE_SHA256.json"

FETCH_OTA_TOOL = ASSETS_DIR / "tools" / "fetch_full_ota_partitions.py"
INSPECT_BOOT_TOOL = ASSETS_DIR / "tools" / "inspect_boot_image.py"
READ_STATE_BIN = ASSETS_DIR / "bin" / "armeabi-v7a" / "read_state"
GHOSTLOCK_BIN = ASSETS_DIR / "bin" / "arm64-v8a" / "ghostlock"
GHOSTLOCK_SRC_DIR = ASSETS_DIR / "native" / "ghostlock-coffey"
GHOSTLOCK_BUILD_SCRIPT = ASSETS_DIR / "tools" / "build_ghostlock_coffey.sh"

UNLOCKED_BOOT_PROPS = {
    "ro.boot.flash.locked": "0",
    "ro.boot.vbmeta.device_state": "unlocked",
    "ro.boot.verifiedbootstate": "orange",
}

IDENTITY_FIELDS = (
    "ro.product.device",
    "ro.product.model",
    "ro.serialno",
    "ro.build.fingerprint",
    "ro.bootloader",
    "ro.boot.slot_suffix",
    "ro.product.cpu.abilist",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.boot.verifiedbootstate",
    "sys.boot_completed",
)

UDEV_RULE_PATH = Path("/etc/udev/rules.d/51-onn-fastboot.rules")
UDEV_RULE_CONTENT = (
    'SUBSYSTEM=="usb", ATTRS{idVendor}=="18d1", ATTRS{idProduct}=="4ee0", MODE="0666"\n'
    'SUBSYSTEM=="usb", ATTRS{idVendor}=="18d1", ATTRS{idProduct}=="4ee7", MODE="0666"\n'
)


def load_registry() -> dict:
    return json.loads(PROFILES_PATH.read_text(encoding="utf-8"))


def _profile_device_names(prof: dict) -> list[str]:
    if "device_names" in prof:
        return list(prof["device_names"])
    return [prof["device"]]


def match_supported_profile(props: dict[str, str], registry: dict | None = None) -> dict | None:
    """Return the exact matching supported profile for `props`, or None if unsupported."""
    reg = registry or load_registry()
    fp = props.get("ro.build.fingerprint", "")
    dev = props.get("ro.product.device", "")
    bl = props.get("ro.bootloader", "")
    slot = props.get("ro.boot.slot_suffix", "")
    serial = props.get("ro.serialno", "")
    abilist = props.get("ro.product.cpu.abilist", "").split(",")

    for prof in reg["supported_profiles"]:
        allowed_devs = _profile_device_names(prof)
        if dev not in allowed_devs or fp != prof["fingerprint"] or bl != prof["bootloader"]:
            continue
        if slot not in prof["supported_slots"]:
            continue
        if prof["abi"] not in abilist:
            continue
        prefixes = prof.get("serial_prefixes", [])
        if prefixes:
            if not any(re.fullmatch(pfx + r"[A-Za-z0-9]+", serial) for pfx in prefixes):
                continue
        else:
            if not re.fullmatch(r"[A-Za-z0-9]{4,}", serial):
                continue
        return prof
    return None


def match_external_model(props: dict[str, str], registry: dict | None = None) -> dict | None:
    reg = registry or load_registry()
    dev = props.get("ro.product.device", "")
    for ext in reg.get("known_external_models", []):
        if ext["device"].lower() == dev.lower():
            return ext
    return None


def match_temp_root_profile(props: dict[str, str], registry: dict | None = None) -> dict | None:
    """Return a matching temporary-root profile (e.g. GhostLock for coffey), or None."""
    reg = registry or load_registry()
    dev = props.get("ro.product.device", "")
    abilist = [a.strip() for a in props.get("ro.product.cpu.abilist", "").split(",") if a.strip()]
    for prof in reg.get("temp_root_profiles", []):
        allowed_devs = _profile_device_names(prof)
        if dev not in allowed_devs:
            continue
        if prof.get("abi") and abilist and prof["abi"] not in abilist:
            continue
        return prof
    return None


def diagnose_mismatch(props: dict[str, str], registry: dict | None = None) -> str:
    """Explain clearly why a connected device did not match a pinned profile."""
    reg = registry or load_registry()
    ext = match_external_model(props, reg)
    if ext:
        return f"Detected {ext['name']}: {ext['note']} ({ext['repo']})"

    dev = props.get("ro.product.device", "<unknown>")
    fp = props.get("ro.build.fingerprint", "<unknown>")
    bl = props.get("ro.bootloader", "<unknown>")
    slot = props.get("ro.boot.slot_suffix", "<unknown>")
    serial = props.get("ro.serialno", "<unknown>")
    serial_pfx = serial[:4] if len(serial) >= 4 else serial

    candidates = [p for p in reg["supported_profiles"] if dev in _profile_device_names(p)]
    if not candidates:
        supported_names = ", ".join(
            sorted({d for p in reg["supported_profiles"] for d in _profile_device_names(p)})
        )
        return (
            f"Unsupported device '{dev}' (fingerprint: {fp}). "
            f"Active profiles cover: {supported_names}. "
            "Click 'Scan Any onn. Compatibility (Read-Only)' to safely probe /dev/tee0 OP-TEE AVB TA "
            "on this device and save a shareable report."
        )

    reasons: list[str] = []
    for p in candidates:
        diffs = []
        if fp != p["fingerprint"]:
            diffs.append(f"fingerprint '{fp}' != '{p['fingerprint']}'")
        if bl != p["bootloader"]:
            diffs.append(f"bootloader '{bl}' != '{p['bootloader']}'")
        if slot not in p["supported_slots"]:
            diffs.append(f"slot '{slot}' not in {p['supported_slots']}")
        prefixes = p.get("serial_prefixes", [])
        if prefixes and not any(re.fullmatch(pfx + r"[A-Za-z0-9]+", serial) for pfx in prefixes):
            diffs.append(f"serial prefix '{serial_pfx}...' not in {prefixes}")
        reasons.append(f"[{p['id']}] " + "; ".join(diffs))
    return f"Device '{dev}' matched hardware family, but failed strict profile checks: " + " | ".join(reasons)
