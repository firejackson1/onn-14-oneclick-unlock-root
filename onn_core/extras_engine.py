"""Optional features adapted from tlsnine/ONN-4K-Pro-Simple:
1. jarvis2 (15016191) app-only ISystemControl -> /dev/tee0 unlock (ssmpoc-teewrite-sdk34.apk).
2. Sva Launcher (clay-36/Sva-launcher) install, Home role setup, and stock launcher toggle.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Callable

from .config import ASSETS_DIR
from .transport import AdbDevice, StopError, require, sha256_file

SVA_PKG = "com.sva.launcher"
SVA_REPO = "clay-36/Sva-launcher"
STOCK_LAUNCHERS = (
    "com.google.android.apps.tv.launcherx",
    "com.google.android.tvlauncher",
)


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


def _find_stock_launcher_pkg(device: AdbDevice) -> str:
    for pkg in STOCK_LAUNCHERS:
        res = device.shell_raw("check-stock-pkg", f"pm path {pkg}", check=False)
        if res.get("returncode") == 0 and "package:" in res.get("stdout", ""):
            return pkg
    return ""


def _is_pkg_disabled(device: AdbDevice, pkg: str) -> bool:
    res = device.shell_raw("list-disabled-pkgs", "pm list packages -d", check=False)
    return f"package:{pkg}" in res.get("stdout", "")


def _is_sva_home(device: AdbDevice) -> bool:
    res = device.shell_raw(
        "check-home-role",
        "cmd role get-role-holders android.app.role.HOME --user 0",
        check=False,
    )
    return SVA_PKG in res.get("stdout", "")


def _fetch_latest_sva_apk(dest_dir: Path, log: Callable[[str], None]) -> tuple[Path, str]:
    api_url = f"https://api.github.com/repos/{SVA_REPO}/releases/latest"
    log(f"Fetching latest Sva Launcher release from {SVA_REPO}...")
    req = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "onn-14-oneclick/1.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        release = json.loads(resp.read().decode("utf-8"))

    tag = release.get("tag_name", "")
    apk_asset = next(
        (a for a in release.get("assets", []) if str(a.get("name", "")).lower().endswith(".apk")),
        None,
    )
    require(bool(tag and apk_asset), f"Could not find APK asset in latest {SVA_REPO} release.")

    apk_url = apk_asset["browser_download_url"]
    apk_path = dest_dir / f"SvaLauncher-{tag}.apk"
    log(f"Downloading Sva Launcher {tag}...")
    dl_req = urllib.request.Request(apk_url, headers={"User-Agent": "onn-14-oneclick/1.0"})
    with urllib.request.urlopen(dl_req, timeout=120) as resp, apk_path.open("wb") as out:
        out.write(resp.read())

    digest = str(apk_asset.get("digest", ""))
    if digest.startswith("sha256:"):
        expected = digest.split(":", 1)[1].lower()
        actual = sha256_file(apk_path)
        require(actual == expected, f"Sva Launcher SHA-256 mismatch: expected {expected}, got {actual}")
        log(f"Verified Sva Launcher SHA-256 ({actual[:16]}...).")
    return apk_path, tag


def install_sva_launcher(
    device: AdbDevice,
    disable_stock: bool = False,
    on_log: Callable[[str], None] | None = None,
) -> dict:
    """Download, install, and set Sva Launcher as Home (optionally disabling stock launcher)."""
    log = on_log or (lambda _m: None)
    with tempfile.TemporaryDirectory() as td:
        apk_path, tag = _fetch_latest_sva_apk(Path(td), log)
        res = device.call("install-sva", "install", "-r", str(apk_path), timeout=60, check=False)
        out = (res.get("stdout", "") + "\n" + res.get("stderr", "")).strip()
        require(
            res.get("returncode") == 0 and "Success" in out,
            f"Sva Launcher install failed: {out}",
        )

    device.shell_raw(
        "set-sva-role",
        f"cmd role add-role-holder --user 0 android.app.role.HOME {SVA_PKG}",
        check=False,
    )
    if not _is_sva_home(device):
        device.shell_raw(
            "set-sva-home-activity",
            f"cmd package set-home-activity --user 0 {SVA_PKG}/.MainActivity",
            check=False,
        )
    if not _is_sva_home(device):
        device.shell_raw(
            "set-sva-role-su",
            f"su -c 'cmd role add-role-holder --user 0 android.app.role.HOME {SVA_PKG}'",
            check=False,
        )
    require(_is_sva_home(device), "Could not set Sva Launcher as Home; select it on TV and retry.")
    log(f"Sva Launcher {tag} installed and set as Home.")

    disabled_pkg = ""
    if disable_stock:
        pkg = _find_stock_launcher_pkg(device)
        require(bool(pkg), "Stock Google TV launcher package not found.")
        if not _is_pkg_disabled(device, pkg):
            device.shell_raw("disable-stock", f"pm disable-user --user 0 {pkg}", check=False)
            if not _is_pkg_disabled(device, pkg):
                device.shell_raw("disable-stock-su", f"su -c 'pm disable-user --user 0 {pkg}'", check=False)
        require(_is_pkg_disabled(device, pkg), f"Could not disable stock launcher {pkg}.")
        disabled_pkg = pkg
        log(f"Disabled stock Google launcher ({pkg}).")

    return {"sva_tag": tag, "home_package": SVA_PKG, "disabled_stock": disabled_pkg}


def restore_stock_launcher(
    device: AdbDevice,
    on_log: Callable[[str], None] | None = None,
) -> dict:
    """Re-enable the stock Google TV launcher and set it as Home."""
    log = on_log or (lambda _m: None)
    pkg = _find_stock_launcher_pkg(device) or STOCK_LAUNCHERS[0]
    if _is_pkg_disabled(device, pkg):
        device.shell_raw("enable-stock", f"pm enable --user 0 {pkg}", check=False)
        if _is_pkg_disabled(device, pkg):
            device.shell_raw("enable-stock-su", f"su -c 'pm enable --user 0 {pkg}'", check=False)
        require(not _is_pkg_disabled(device, pkg), f"Could not re-enable stock launcher {pkg}.")
    device.shell_raw(
        "restore-stock-role",
        f"cmd role add-role-holder --user 0 android.app.role.HOME {pkg}",
        check=False,
    )
    log(f"Restored stock Google launcher ({pkg}).")
    return {"restored_package": pkg}
