"""Multi-device partition preparation, fastbootd flashing, and verification helpers."""
from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

from .config import (
    FETCH_OTA_TOOL,
    INSPECT_BOOT_TOOL,
    UDEV_RULE_CONTENT,
    UDEV_RULE_PATH,
)
from .transport import (
    AdbDevice,
    FastbootDevice,
    Session,
    StopError,
    list_fastboot_devices,
    require,
    save_json,
    sha256_file,
    utc_now,
)


def udev_rules_installed() -> bool:
    if sys.platform != "linux":
        return True
    if not UDEV_RULE_PATH.is_file():
        return False
    text = UDEV_RULE_PATH.read_text(encoding="utf-8", errors="replace")
    return "18d1" in text and "4ee0" in text and "4ee7" in text


def install_udev_rules_linux(prefer_gui_auth: bool = False) -> tuple[bool, str]:
    if sys.platform != "linux":
        return True, "Not on Linux; udev rules skipped."
    if udev_rules_installed():
        return True, f"udev rules already present at {UDEV_RULE_PATH}."

    script = (
        f"cat <<'EOF' > {UDEV_RULE_PATH}\n"
        f"{UDEV_RULE_CONTENT}"
        f"EOF\n"
        "udevadm control --reload-rules && udevadm trigger\n"
    )
    elev = None
    if prefer_gui_auth and shutil.which("pkexec"):
        elev = ["pkexec", "sh", "-c", script]
    elif shutil.which("sudo"):
        elev = ["sudo", "sh", "-c", script]
    elif shutil.which("pkexec"):
        elev = ["pkexec", "sh", "-c", script]
    else:
        return False, "Neither pkexec nor sudo found to install udev rules."

    proc = subprocess.run(elev, capture_output=True, text=True, check=False)
    if proc.returncode == 0 and udev_rules_installed():
        return True, f"Installed and reloaded {UDEV_RULE_PATH}."
    return False, (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()


def validate_android_boot_layout(path: Path, part_base: str, expected_size: int) -> dict:
    require(path.is_file(), f"Missing image file: {path}")
    size = path.stat().st_size
    require(
        size == expected_size,
        f"{part_base} size mismatch: expected {expected_size} bytes, got {size}",
    )
    with path.open("rb") as fh:
        header = fh.read(4096)
    require(header[:8] == b"ANDROID!", f"{path.name} is missing ANDROID! boot header")
    kernel_size, ramdisk_size = struct.unpack_from("<II", header, 8)
    header_version = struct.unpack_from("<I", header, 40)[0]
    if part_base == "init_boot":
        require(
            kernel_size == 0 and header_version == 4 and 0 < ramdisk_size <= size - 4096,
            f"Invalid init_boot layout (v={header_version}, kernel={kernel_size}, ramdisk={ramdisk_size})",
        )
    return {
        "bytes": size,
        "sha256": sha256_file(path),
        "header_version": header_version,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
    }


def ensure_stock_partition_image(session: Session, profile: dict, cache_dir: Path) -> Path:
    """Fetch and verify exact stock boot or init_boot image from Google's full OTA."""
    part_base = profile["root_partition_base"]
    expected_size = profile["stock_partition_size"]
    expected_sha256 = profile["stock_partition_sha256"]

    images_dir = cache_dir / f"stock-{profile['id']}"
    img_path = images_dir / f"{part_base}.img"

    if img_path.is_file():
        if img_path.stat().st_size == expected_size and sha256_file(img_path) == expected_sha256:
            session.log(f"Using cached verified stock {part_base}.img: {img_path}")
        else:
            img_path.unlink()

    if not img_path.is_file():
        images_dir.mkdir(parents=True, exist_ok=True)
        expected_json = session.path / f"expected-{profile['id']}.json"
        save_json(
            expected_json,
            {part_base: {"size": expected_size, "sha256": expected_sha256}},
        )
        session.log(
            f"Fetching stock {part_base}.img ({expected_size // (1024 * 1024)} MiB) "
            "from Google OTA via HTTP range requests..."
        )
        session.run(
            f"fetch-stock-{part_base}",
            [
                sys.executable,
                str(FETCH_OTA_TOOL),
                "--url",
                profile["ota_url"],
                "--expected",
                str(expected_json),
                "--images-dir",
                str(images_dir),
                "--receipt-dir",
                str(session.path / "stock-ota-fetch"),
                part_base,
            ],
            timeout=300,
            check=True,
        )

    info = validate_android_boot_layout(img_path, part_base, expected_size)
    require(
        info["sha256"] == expected_sha256,
        f"Stock {part_base}.img SHA-256 mismatch: expected {expected_sha256}, got {info['sha256']}",
    )

    inspect_res = session.run(
        f"inspect-stock-{part_base}",
        [sys.executable, str(INSPECT_BOOT_TOOL), str(img_path)],
        timeout=60,
        check=True,
    )
    report = json.loads(inspect_res["stdout"])
    entry = next(iter(report.values()))
    ramdisk_info = entry.get("ramdisk_entries", {})
    require(
        isinstance(ramdisk_info, dict) and ramdisk_info.get("has_init") is True,
        f"Stock {part_base}.img did not contain generic ramdisk init: {entry}",
    )
    session.log(f"Verified stock {part_base}.img (SHA-256: {expected_sha256[:16]}..., has_init=True).")
    return img_path


def ensure_magisk_apk(session: Session, magisk_cfg: dict, cache_dir: Path) -> Path:
    expected_hash = magisk_cfg["apk_sha256"]
    if magisk_cfg.get("apk_path"):
        from .config import ASSETS_DIR

        bundled = ASSETS_DIR / magisk_cfg["apk_path"]
        require(bundled.is_file(), f"Missing bundled Magisk APK: {bundled}")
        actual = sha256_file(bundled)
        require(
            actual == expected_hash,
            f"Bundled Magisk APK SHA-256 mismatch: expected {expected_hash}, got {actual}",
        )
        session.log(f"Using bundled verified Magisk v{magisk_cfg['version']} APK.")
        return bundled

    cache_dir.mkdir(parents=True, exist_ok=True)
    apk_path = cache_dir / f"Magisk-v{magisk_cfg['version']}.apk"

    if apk_path.is_file():
        if sha256_file(apk_path) == expected_hash:
            session.log(f"Using cached verified Magisk v{magisk_cfg['version']} APK.")
            return apk_path
        apk_path.unlink()

    session.log(f"Downloading official Magisk v{magisk_cfg['version']} APK...")
    tmp_path = apk_path.with_suffix(".apk.tmp")
    req = urllib.request.Request(
        magisk_cfg["apk_url"],
        headers={"User-Agent": "onn-14-oneclick/1.0"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp, tmp_path.open("wb") as out:
        shutil.copyfileobj(resp, out)

    actual = sha256_file(tmp_path)
    if actual != expected_hash:
        tmp_path.unlink(missing_ok=True)
        raise StopError(f"Magisk APK SHA-256 mismatch: expected {expected_hash}, got {actual}")
    tmp_path.replace(apk_path)
    session.log("Verified official Magisk APK SHA-256.")
    return apk_path


def extract_magisk_kit(apk_path: Path, expected_apk_sha256: str, kit_dir: Path) -> list[str]:
    require(
        sha256_file(apk_path) == expected_apk_sha256,
        "Magisk APK SHA-256 does not match pinned release.",
    )
    if kit_dir.exists():
        shutil.rmtree(kit_dir)
    kit_dir.mkdir(parents=True, exist_ok=True)

    extracted: list[str] = []
    with zipfile.ZipFile(apk_path, "r") as archive:
        for name in archive.namelist():
            dest = None
            if name.startswith("lib/armeabi-v7a/lib") and name.endswith(".so"):
                dest = name.rsplit("/", 1)[1][3:-3]
            elif name.startswith("assets/") and (
                name.endswith(".sh") or name == "assets/stub.apk"
            ):
                dest = name.split("/", 1)[1]
            if dest is not None:
                require(
                    bool(re.fullmatch(r"[A-Za-z0-9_.-]+", dest)),
                    f"Unexpected filename in Magisk APK: {dest!r}",
                )
                (kit_dir / dest).write_bytes(archive.read(name))
                extracted.append(dest)

    required_files = [
        "busybox",
        "magisk",
        "magiskinit",
        "magiskboot",
        "init-ld",
        "stub.apk",
        "boot_patch.sh",
        "util_functions.sh",
    ]
    missing = [f for f in required_files if not (kit_dir / f).is_file()]
    require(not missing, f"Incomplete Magisk armeabi-v7a kit; missing: {missing}")
    return sorted(extracted)


def install_magisk_and_patch_partition(
    device: AdbDevice,
    profile: dict,
    magisk_cfg: dict,
    stock_img: Path,
    cache_dir: Path,
) -> tuple[Path, str]:
    """Install Magisk APK and patch stock boot/init_boot on the target device."""
    part_base = profile["root_partition_base"]
    expected_size = profile["stock_partition_size"]
    pinned_patched_sha = profile.get("patched_partition_sha256")

    device.s.log(f"Installing Magisk v{magisk_cfg['version']} APK on device...")
    device.call("install-magisk", "install", "-r", str(magisk_apk := ensure_magisk_apk(device.s, magisk_cfg, cache_dir)), timeout=90, check=True)

    serial = device.binding["ro.serialno"]
    serial_tag = re.sub(r"[^A-Za-z0-9]+", "", serial)[:12]
    patched_dir = cache_dir / f"patched-{profile['id']}-{serial_tag}"
    patched_dir.mkdir(parents=True, exist_ok=True)
    patched_img = patched_dir / f"patched-{part_base}.img"

    if patched_img.is_file() and pinned_patched_sha:
        if (
            patched_img.stat().st_size == expected_size
            and sha256_file(patched_img) == pinned_patched_sha
        ):
            device.s.log(f"Using cached verified patched {part_base} image: {patched_img}")
            return patched_img, pinned_patched_sha

    kit_dir = cache_dir / "magisk-kit"
    extract_magisk_kit(magisk_apk, magisk_cfg["apk_sha256"], kit_dir)

    remote_dir = "/data/local/tmp/onn-magisk-patch"
    device.shell_raw("clean-patch-dir", f"rm -rf {remote_dir} && mkdir -p {remote_dir}")
    try:
        for item in sorted(kit_dir.iterdir()):
            device.push_checked(item, f"{remote_dir}/{item.name}", timeout=60)
        device.push_checked(stock_img, f"{remote_dir}/stock.img", timeout=120)

        exec_bins = [
            f"{remote_dir}/{b}"
            for b in ("busybox", "magisk", "magiskboot", "magiskinit", "init-ld", "magiskpolicy")
            if (kit_dir / b).is_file()
        ]
        device.shell_raw("chmod-magisk-kit", "chmod 755 " + " ".join(exec_bins))

        device.s.log(f"Patching {part_base}.img on device with Magisk v{magisk_cfg['version']}...")
        patch_cmd = (
            f"cd {remote_dir} && "
            "KEEPVERITY=true KEEPFORCEENCRYPT=true PATCHVBMETAFLAG=false "
            "RECOVERYMODE=false LEGACYSAR=false sh boot_patch.sh stock.img"
        )
        patch_res = device.shell_raw("run-boot-patch", patch_cmd, timeout=180, check=True)
        require(
            "Stock boot image detected" in (patch_res["stdout"] + patch_res["stderr"]),
            "boot_patch.sh did not confirm 'Stock boot image detected'.",
        )

        device.call(
            "pull-patched-img",
            "pull",
            f"{remote_dir}/new-boot.img",
            str(patched_img),
            timeout=120,
            check=True,
        )
    finally:
        device.shell_raw("cleanup-patch-dir", f"rm -rf {remote_dir}", check=False)

    info = validate_android_boot_layout(patched_img, part_base, expected_size)
    actual_sha = info["sha256"]
    require(
        actual_sha != profile["stock_partition_sha256"],
        "Patched image SHA-256 is unchanged from stock.",
    )
    if pinned_patched_sha:
        require(
            actual_sha == pinned_patched_sha,
            f"Patched {part_base} SHA-256 mismatch: expected {pinned_patched_sha}, got {actual_sha}",
        )

    slot_suffix = device.binding["ro.boot.slot_suffix"]
    target_partition = f"{part_base}{slot_suffix}"
    save_json(
        device.s.path / "magisk-patch-receipt.json",
        {
            "at": utc_now(),
            "profile_id": profile["id"],
            "binding": device.binding,
            "target_partition": target_partition,
            "foreign_patch_source": bool(profile.get("foreign_patch_source")),
            "stock_sha256": profile["stock_partition_sha256"],
            "patched_path": str(patched_img),
            "patched_size": expected_size,
            "patched_sha256": actual_sha,
        },
    )
    device.s.log(f"Verified patched {target_partition} image (SHA-256: {actual_sha}).")
    return patched_img, actual_sha


def flash_partition_via_fastbootd(
    device: AdbDevice,
    profile: dict,
    fastboot_path: str,
    patched_img: Path,
    expected_patched_sha256: str,
    poll_timeout: int = 90,
    on_wait: Callable[[str], None] | None = None,
) -> dict:
    """Reboot into userspace Fastbootd and flash the active slot's boot/init_boot partition."""
    part_base = profile["root_partition_base"]
    expected_size = profile["stock_partition_size"]
    slot_suffix = device.binding["ro.boot.slot_suffix"]
    require(slot_suffix in ("_a", "_b"), f"Invalid active slot suffix: {slot_suffix!r}")
    expected_slot_letter = slot_suffix[1:]
    target_partition = f"{part_base}_{expected_slot_letter}"
    expected_serial = device.binding["ro.serialno"]

    info = validate_android_boot_layout(patched_img, part_base, expected_size)
    require(
        info["sha256"] == expected_patched_sha256,
        "Patched image changed on disk before flash; aborting.",
    )

    device.s.log("Rebooting into userspace recovery Fastbootd (`adb reboot fastboot`)...")
    device.call("reboot-fastbootd", "reboot", "fastboot", timeout=20, check=True)

    deadline = time.monotonic() + poll_timeout
    fb_serial = None
    while time.monotonic() < deadline:
        found = list_fastboot_devices(fastboot_path)
        if found:
            matching = [s for s, _ in found if s == expected_serial]
            fb_serial = matching[0] if matching else found[0][0]
            break
        if on_wait:
            on_wait("Waiting for USB Fastbootd device (18d1:4ee0)...")
        time.sleep(2.0)

    require(
        fb_serial is not None,
        "Timed out waiting for USB Fastbootd device. Check the USB data cable "
        "and udev rules (/etc/udev/rules.d/51-onn-fastboot.rules).",
    )

    fb = FastbootDevice(device.s, fastboot_path, serial=fb_serial)
    is_userspace = fb.getvar("is-userspace").lower()
    require(
        is_userspace == "yes",
        f"Refusing to flash: expected userspace fastbootd (is-userspace=yes), got '{is_userspace}'.",
    )

    reported_serial = fb.getvar("serialno")
    if reported_serial and reported_serial.lower() != "unknown":
        require(
            reported_serial == expected_serial,
            f"Fastbootd serial mismatch: expected '{expected_serial}', got '{reported_serial}'.",
        )

    raw_slot = fb.getvar("current-slot").lower().lstrip("_")
    require(
        raw_slot == expected_slot_letter,
        f"Refusing to flash: fastbootd current-slot '{raw_slot}' != Android active slot '{expected_slot_letter}'.",
    )

    device.s.log(f"Flashing {target_partition} via Fastbootd...")
    fb.call(f"flash-{target_partition}", "flash", target_partition, str(patched_img), timeout=120, check=True)

    receipt = {
        "at": utc_now(),
        "profile_id": profile["id"],
        "fastboot_serial": fb_serial,
        "is_userspace": is_userspace,
        "current_slot": raw_slot,
        "partition": target_partition,
        "image": str(patched_img),
        "size": expected_size,
        "sha256": expected_patched_sha256,
    }
    save_json(device.s.path / "fastbootd-flash-receipt.json", receipt)

    device.s.log("Flash succeeded. Rebooting back into Android TV...")
    fb.call("fastboot-reboot", "reboot", timeout=30, check=True)
    return receipt


def launch_magisk_foreground(device: AdbDevice, magisk_package: str) -> None:
    device.shell_raw("wake-display", "input keyevent 224", check=False)
    time.sleep(0.8)
    device.shell_raw("stop-magisk", f"am force-stop {magisk_package}", check=False)
    time.sleep(0.5)
    device.shell_raw(
        "launch-magisk",
        f"monkey -p {magisk_package} -c android.intent.category.LAUNCHER 1",
        check=False,
    )


def grant_shell_superuser(
    device: AdbDevice,
    magisk_package: str,
    keyevent_delay: float = 3.5,
) -> bool:
    # First check if shell already has root without needing keyevents (only quick check with Magisk open)
    launch_magisk_foreground(device, magisk_package)
    time.sleep(2.5)

    device.s.log("Requesting shell root (`su -c id`) and driving Grant via DPAD keyevents...")
    proc = subprocess.Popen(
        [device.adb, "-s", device.target, "shell", "su", "-c", "id"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(keyevent_delay)
        if proc.poll() is None:
            device.shell_raw("su-dpad-right", "input keyevent 22", check=False)
            time.sleep(0.4)
            device.shell_raw("su-dpad-center", "input keyevent 23", check=False)
        stdout, stderr = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()

    save_json(
        device.s.path / "su-grant-attempt.json",
        {
            "at": utc_now(),
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
        },
    )
    return proc.returncode == 0 and "uid=0(root)" in stdout


def set_automatic_ota_updates_disabled(device: AdbDevice, disabled: bool = True) -> str:
    val = "1" if disabled else "0"
    device.shell("set-ota-auto-disable", "settings", "put", "global", "ota_disable_automatic_update", val)
    readback = device.text("get-ota-auto-disable", "settings", "get", "global", "ota_disable_automatic_update")
    require(readback == val, f"Expected ota_disable_automatic_update={val}, got {readback!r}")
    return readback


def run_verification_battery(
    device: AdbDevice,
    profile: dict,
    expected_patched_sha256: str | None = None,
) -> dict:
    part_base = profile["root_partition_base"]
    slot_suffix = device.binding["ro.boot.slot_suffix"]
    target_partition = f"{part_base}{slot_suffix}"

    su_id = device.shell_raw("verify-su-id", "su -c id", timeout=15, check=True)["stdout"].strip()
    require("uid=0(root)" in su_id, f"Root shell verification failed: {su_id!r}")

    selinux = device.shell_raw("verify-getenforce", "getenforce", timeout=10, check=True)["stdout"].strip()
    require(selinux.lower() == "enforcing", f"Expected SELinux Enforcing, got {selinux!r}")

    policies = device.shell_raw(
        "verify-su-policies",
        'su -c "magisk --sqlite \\"select * from policies\\""',
        timeout=15,
        check=True,
    )["stdout"].strip()
    require(
        "uid=2000|policy=2" in policies,
        f"Expected Allow policy for shell (uid=2000), got: {policies!r}",
    )

    magisk_dir = device.shell_raw(
        "verify-magisk-dir",
        'su -c "ls /data/adb/magisk"',
        timeout=15,
        check=True,
    )["stdout"].strip()
    require(
        "magiskboot" in magisk_dir and "busybox" in magisk_dir,
        f"/data/adb/magisk looks incomplete: {magisk_dir!r}",
    )

    device.s.log(f"Reading back /dev/block/by-name/{target_partition} to verify SHA-256...")
    readback_out = device.shell_raw(
        f"verify-{target_partition}-readback",
        f'su -c "dd if=/dev/block/by-name/{target_partition} bs=4M 2>/dev/null | sha256sum"',
        timeout=60,
        check=True,
    )["stdout"].strip()
    readback_hash = readback_out.split()[0].lower() if readback_out else ""
    expected_sha = expected_patched_sha256 or profile.get("patched_partition_sha256")
    if expected_sha:
        require(
            readback_hash == expected_sha.lower(),
            f"{target_partition} readback SHA-256 mismatch: expected {expected_sha}, got {readback_hash}",
        )

    vbs = device.text("verify-vbs", "getprop", "ro.boot.verifiedbootstate")
    slot = device.text("verify-slot", "getprop", "ro.boot.slot_suffix")
    require(vbs == "orange", f"Expected verifiedbootstate=orange, got {vbs!r}")
    require(slot == slot_suffix, f"Expected slot_suffix={slot_suffix}, got {slot!r}")

    result = {
        "at": utc_now(),
        "profile_id": profile["id"],
        "target_partition": target_partition,
        "su_id": su_id,
        "selinux": selinux,
        "policies": policies,
        "magisk_dir_entries": magisk_dir.split(),
        "partition_readback_sha256": readback_hash,
        "matches_expected_patched_image": bool(expected_sha and readback_hash == expected_sha.lower()),
        "verifiedbootstate": vbs,
        "slot_suffix": slot,
        "all_checks_passed": True,
    }
    save_json(device.s.path / "root-verify-result.json", result)
    return result
