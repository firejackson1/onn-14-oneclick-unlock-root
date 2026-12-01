"""Safe subprocess transport for ADB and Fastboot, plus structured receipt logging."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Callable


class StopError(RuntimeError):
    """Hard stop condition — never auto-retry on a failed state-changing step."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise StopError(message)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def save_json(path: Path, data: object, exclusive: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    mode = "x" if exclusive else "w"
    with path.open(mode, encoding="utf-8") as fh:
        fh.write(payload)


def find_tool(name: str, explicit: str | None = None) -> str | None:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p)
    found = shutil.which(name)
    if found:
        return found
    app_root = Path(__file__).resolve().parent.parent
    exe = f"{name}.exe"
    for candidate in (
        app_root / "cache" / "platform-tools" / name,
        app_root / "cache" / "platform-tools" / exe,
        Path.home() / "platform-tools" / name,
        Path.home() / "platform-tools" / exe,
        Path("/usr/local/bin") / name,
        Path("/usr/bin") / name,
        Path("/opt/android-sdk/platform-tools") / name,
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def parse_getprop(output: str) -> dict[str, str]:
    props: dict[str, str] = {}
    pattern = re.compile(r"^\[([^\]]+)\]: \[(.*)\]$")
    for line in output.splitlines():
        m = pattern.match(line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return props


def redact_serial(serial: str) -> str:
    if not serial:
        return ""
    m = re.match(r"^([A-Za-z]+)", serial)
    prefix = m.group(1) if m else serial[:4]
    return f"{prefix}<REDACTED:{len(serial)}chars>"


class Session:
    """Append-only receipt directory for one workflow run."""

    def __init__(
        self,
        work_root: Path,
        purpose: str,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.work = work_root.resolve()
        self.work.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = self.work / f"{stamp}-{purpose}-{uuid.uuid4().hex[:8]}"
        self.path.mkdir(parents=True, exist_ok=True)
        self.counter = 0
        self._logger = logger or (lambda _msg: None)

    def log(self, message: str) -> None:
        self._logger(message)

    def run(
        self,
        label: str,
        argv: list[str],
        timeout: int = 30,
        check: bool = True,
    ) -> dict:
        self.counter += 1
        started = time.monotonic()
        record: dict = {
            "at": utc_now(),
            "label": label,
            "argv": [str(x) for x in argv],
            "timeout_seconds": timeout,
            "timed_out": False,
        }
        try:
            proc = subprocess.run(
                [str(x) for x in argv],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            record["returncode"] = proc.returncode
            record["stdout"] = proc.stdout
            record["stderr"] = proc.stderr
        except subprocess.TimeoutExpired as exc:
            record["timed_out"] = True
            record["returncode"] = None
            record["stdout"] = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            record["stderr"] = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
        except OSError as exc:
            record["returncode"] = -1
            record["stdout"] = ""
            record["stderr"] = str(exc)

        record["duration_seconds"] = round(time.monotonic() - started, 3)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)
        save_json(self.path / f"{self.counter:03d}-{safe_label}.json", record)

        if check and (record["timed_out"] or record["returncode"] != 0):
            detail = (record["stderr"] or record["stdout"] or "").strip()
            raise StopError(
                f"Command '{label}' failed (rc={record['returncode']}, "
                f"timeout={record['timed_out']}): {detail[:400]}"
            )
        return record


def list_adb_devices(adb_path: str) -> list[tuple[str, str]]:
    proc = subprocess.run(
        [adb_path, "devices"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    results: list[tuple[str, str]] = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            results.append((parts[0], parts[1]))
    return results


def adb_connect(adb_path: str, address: str) -> tuple[bool, str]:
    target = address if ":" in address else f"{address}:5555"
    proc = subprocess.run(
        [adb_path, "connect", target],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    ok = proc.returncode == 0 and (
        "connected to" in out.lower() or "already connected" in out.lower()
    )
    return ok, out


def list_fastboot_devices(fastboot_path: str) -> list[tuple[str, str]]:
    proc = subprocess.run(
        [fastboot_path, "devices"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    results: list[tuple[str, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            results.append((parts[0], parts[1]))
    return results


class AdbDevice:
    """Bound ADB handle with strict identity validation and receipted commands."""

    def __init__(self, session: Session, target: str, adb_path: str) -> None:
        self.s = session
        self.target = target
        self.adb = adb_path
        self.binding: dict[str, str] = {}
        self.profile: dict | None = None

    def call(
        self,
        label: str,
        *args: str,
        timeout: int = 30,
        check: bool = True,
    ) -> dict:
        return self.s.run(
            label,
            [self.adb, "-s", self.target, *args],
            timeout=timeout,
            check=check,
        )

    def shell(
        self,
        label: str,
        *args: str,
        timeout: int = 30,
        check: bool = True,
    ) -> dict:
        cmd = " ".join(shlex.quote(a) for a in args) if len(args) > 1 else args[0]
        return self.call(label, "shell", cmd, timeout=timeout, check=check)

    def shell_raw(
        self,
        label: str,
        command: str,
        timeout: int = 30,
        check: bool = True,
    ) -> dict:
        return self.call(label, "shell", command, timeout=timeout, check=check)

    def text(self, label: str, *args: str, timeout: int = 20) -> str:
        res = self.shell(label, *args, timeout=timeout, check=True)
        return res["stdout"].strip()

    def getprops(self, label: str = "getprop") -> dict[str, str]:
        res = self.shell(label, "getprop", timeout=15, check=True)
        return parse_getprop(res["stdout"])

    def boot_id(self) -> str:
        bid = self.text("boot-id", "cat", "/proc/sys/kernel/random/boot_id")
        require(
            bool(re.fullmatch(r"[0-9a-fA-F-]{36}", bid)),
            f"Unexpected kernel boot_id: {bid!r}",
        )
        return bid

    def push_checked(self, source: Path, remote: str, timeout: int = 60) -> None:
        self.call("push", "push", str(source), remote, timeout=timeout, check=True)
        out = self.text("staged-hash", "sha256sum", remote, timeout=20).split()
        expected = sha256_file(source)
        require(
            bool(out) and out[0].lower() == expected.lower(),
            f"Staged file SHA-256 mismatch for {remote}: expected {expected}, got {out}",
        )


class FastbootDevice:
    """Receipted Fastboot handle bound to recovery Fastbootd."""

    def __init__(
        self,
        session: Session,
        fastboot_path: str,
        serial: str | None = None,
    ) -> None:
        self.s = session
        self.fastboot = fastboot_path
        self.serial = serial

    def call(
        self,
        label: str,
        *args: str,
        timeout: int = 120,
        check: bool = True,
    ) -> dict:
        argv = [self.fastboot]
        if self.serial:
            argv += ["-s", self.serial]
        argv += list(args)
        return self.s.run(label, argv, timeout=timeout, check=check)

    def getvar(self, name: str) -> str:
        res = self.call(f"fastboot-getvar-{name}", "getvar", name, timeout=15, check=True)
        combined = res["stdout"] + "\n" + res["stderr"]
        for line in combined.splitlines():
            m = re.match(rf"^\s*{re.escape(name)}\s*:\s*(.+?)\s*$", line, re.IGNORECASE)
            if m:
                return m.group(1).strip()
        raise StopError(f"Could not parse fastboot getvar {name}: {combined.strip()}")
