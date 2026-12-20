"""Optional features adapted from tlsnine/ONN-4K-Pro-Simple:
jarvis2 (15016191) app-only ISystemControl -> /dev/tee0 unlock (ssmpoc-teewrite-sdk34.apk).
"""
from __future__ import annotations

import re
import time
from typing import Callable

from .config import ASSETS_DIR
from .transport import AdbDevice, StopError, require


def _wait_for_ssmpoc_logcat(device: AdbDevice, pattern: str, timeout_s: int = 90) -> str:
    deadline = time.monotonic() + timeout_s
    regex = re.compile(pattern)
    while time.monotonic() < deadline:
        res = device.shell("read-ssmpoc-logcat", "logcat", "-d", "-s", "SSMPOC:I", check=False)
        for line in res.get("stdout", "").splitlines():
            if regex.search(line):
                return line.strip()
        time.sleep(1.0)
    raise StopError(f"Timed out waiting for logcat pattern `{pattern}` from SSMPOC.")


def unlock_jarvis2_via_app(
    device: AdbDevice,
    profile: dict,
    on_log: Callable[[str], None] | None = None,
) -> dict:
    """Unlock jarvis2 build 15016191 via tlsnine/ONN-4K-Pro-Simple ssmpoc-teewrite APK."""
    log = on_log or (lambda _m: None)
    teewrite_rel = profile.get("app_unlock_teewrite_apk")
    tee_rel = profile.get("app_unlock_tee_apk")
    require(
        bool(teewrite_rel and tee_rel),
        f"Profile '{profile['id']}' does not configure app-based unlock APKs.",
    )
    teewrite_apk = ASSETS_DIR / teewrite_rel
    tee_apk = ASSETS_DIR / tee_rel
    require(teewrite_apk.is_file(), f"Missing {teewrite_apk}")
    require(tee_apk.is_file(), f"Missing {tee_apk}")

    try:
        log("1/2 Installing stage-6 ssmpoc-teewrite-sdk34.apk...")
        device.call("install-ssmpoc-teewrite", "install", "-r", str(teewrite_apk), timeout=60)
        device.shell("stop-ssmpoc-teewrite", "am", "force-stop", "com.ssmpoc.teewrite", check=False)
        device.shell("clear-logcat-6", "logcat", "-c", check=False)
        device.shell(
            "start-ssmpoc-teewrite",
            "am",
            "start",
            "-n",
            "com.ssmpoc.teewrite/com.f01.poc.MainActivity",
        )
        stage6_line = _wait_for_ssmpoc_logcat(device, r"SSM_RESULT stage=6", timeout_s=90)
        log(f"Stage-6 result: {stage6_line}")

        log("2/2 Verifying lock state with stage-5 ssmpoc-tee-sdk34.apk...")
        device.call("install-ssmpoc-tee", "install", "-r", str(tee_apk), timeout=60)
        device.shell("stop-ssmpoc-tee", "am", "force-stop", "com.ssmpoc.tee", check=False)
        device.shell("clear-logcat-5", "logcat", "-c", check=False)
        device.shell(
            "start-ssmpoc-tee",
            "am",
            "start",
            "-n",
            "com.ssmpoc.tee/com.f01.poc.MainActivity",
        )
        stage5_line = _wait_for_ssmpoc_logcat(device, r"SSM_RESULT stage=5", timeout_s=90)
        log(f"Stage-5 result: {stage5_line}")
        require("state=0" in stage5_line, f"App unlock did not flip lock state to 0: {stage5_line}")
    finally:
        device.call("uninstall-ssmpoc-teewrite", "uninstall", "com.ssmpoc.teewrite", check=False)
        device.call("uninstall-ssmpoc-tee", "uninstall", "com.ssmpoc.tee", check=False)

    return {"method": "app-unlock", "stage6": stage6_line, "stage5": stage5_line}
