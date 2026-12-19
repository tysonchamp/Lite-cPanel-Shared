import json
import os
import platform
import queue
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime

SAFE_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,127}(?::[a-z0-9\-]+)?$")

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_CACHE_FILENAME = "os_updates_cache.json"

_APT_LOCK = threading.Lock()

_RUNTIME_PREFIXES = (
    "php",
    "nginx",
    "apache2",
    "mariadb",
    "mysql",
    "docker",
    "containerd",
    "nodejs",
    "npm",
    "python3",
    "openssl",
    "openssh",
    "bind9",
    "pure-ftpd",
    "certbot",
    "mongodb",
    "mongod",
    "redis",
    "libssl",
    "libc6",
    "systemd",
)

_KERNEL_PREFIXES = (
    "linux-image",
    "linux-headers",
    "linux-generic",
    "linux-modules",
    "linux-base",
    "linux-firmware",
    "linux-tools",
    "linux-virtual",
    "linux-cloud",
    "linux-aws",
    "linux-azure",
    "linux-gcp",
    "linux-oem",
)


def _get_cache_file():
    if os.geteuid() == 0:
        os.makedirs(_PROD_DATA_DIR, exist_ok=True)
        return os.path.join(_PROD_DATA_DIR, _CACHE_FILENAME)
    os.makedirs(_FALLBACK_DATA_DIR, exist_ok=True)
    return os.path.join(_FALLBACK_DATA_DIR, _CACHE_FILENAME)


def _non_interactive_env():
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["DEBCONF_NONINTERACTIVE_SEEN"] = "true"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    # List-only prevents needrestart from killing cpanel.service mid-stream during upgrade
    env["NEEDRESTART_MODE"] = "l"
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def is_valid_package_name(name):
    return isinstance(name, str) and bool(SAFE_PKG_NAME_RE.match(name))


def get_os_info():
    """Return OS pretty name, ID, version, and running kernel release."""
    info = {
        "pretty_name": f"{platform.system()} {platform.release()}",
        "id": platform.system().lower(),
        "version_id": "",
        "kernel": platform.release(),
        "arch": platform.machine(),
    }
    os_release = "/etc/os-release"
    if os.path.isfile(os_release):
        try:
            with open(os_release, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    v = v.strip().strip('"').strip("'")
                    if k == "PRETTY_NAME" and v:
                        info["pretty_name"] = v
                    elif k == "ID" and v:
                        info["id"] = v
                    elif k == "VERSION_ID" and v:
                        info["version_id"] = v
        except OSError:
            pass
    return info


def is_reboot_required():
    return os.path.exists("/var/run/reboot-required")


def get_reboot_required_packages():
    path = "/var/run/reboot-required.pkgs"
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            seen = []
            for line in f:
                pkg = line.strip()
                if pkg and pkg not in seen:
                    seen.append(pkg)
            return seen
    except OSError:
        return []


def classify_package(name, repo=""):
    """Classify an upgradable APT package into (category, is_security)."""
    lname = (name or "").lower()
    lrepo = (repo or "").lower()
    is_security = ("security" in lrepo) or ("-sec" in lrepo)
    if is_security:
        return "security", True
    if lname.startswith(_KERNEL_PREFIXES):
        return "kernel", False
    if lname.startswith(_RUNTIME_PREFIXES):
        return "runtime", False
    return "system", False


def _parse_apt_list_upgradable(stdout):
    """
    Parse `apt list --upgradable` output lines like:
    nginx/noble-security,noble-updates 1.24.0-2ubuntu7.5 amd64 [upgradable from: 1.24.0-2ubuntu7.3]
    """
    packages = []
    line_re = re.compile(
        r"^(?P<name>[^\s/]+)/(?P<repo>\S+)\s+(?P<new_ver>\S+)\s+(?P<arch>\S+)\s+\[upgradable from:\s*(?P<cur_ver>[^\]]+)\]"
    )
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("Listing...") or line.startswith("WARNING:"):
            continue
        m = line_re.match(line)
        if not m:
            continue
        name = m.group("name").strip()
        repo = m.group("repo").strip()
        new_ver = m.group("new_ver").strip()
        arch = m.group("arch").strip()
        cur_ver = m.group("cur_ver").strip()
        category, is_security = classify_package(name, repo)
        packages.append({
            "name": name,
            "repo": repo,
            "current_version": cur_ver,
            "new_version": new_ver,
            "arch": arch,
            "category": category,
            "is_security": is_security,
        })
    # Security first, then kernel, runtime, system, then alphabetical
    order = {"security": 0, "kernel": 1, "runtime": 2, "system": 3}
    packages.sort(key=lambda p: (order.get(p["category"], 9), p["name"].lower()))
    return packages


def _parse_apt_get_sim_upgrade(stdout):
    """
    Fallback parser for `apt-get -s upgrade` lines like:
    Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
    """
    packages = []
    sim_re = re.compile(
        r"^Inst\s+(?P<name>\S+)\s+\[(?P<cur_ver>[^\]]+)\]\s+\((?P<new_ver>\S+)\s+(?P<repo>[^\[\)]+?)(?:\s+\[(?P<arch>[^\]]+)\])?\)"
    )
    for raw in (stdout or "").splitlines():
        m = sim_re.match(raw.strip())
        if not m:
            continue
        name = m.group("name").strip()
        repo = m.group("repo").strip()
        new_ver = m.group("new_ver").strip()
        cur_ver = m.group("cur_ver").strip()
        arch = (m.group("arch") or "").strip()
        category, is_security = classify_package(name, repo)
        packages.append({
            "name": name,
            "repo": repo,
            "current_version": cur_ver,
            "new_version": new_ver,
            "arch": arch,
            "category": category,
            "is_security": is_security,
        })
    order = {"security": 0, "kernel": 1, "runtime": 2, "system": 3}
    packages.sort(key=lambda p: (order.get(p["category"], 9), p["name"].lower()))
    return packages


def _build_counts(packages):
    counts = {"total": len(packages), "security": 0, "kernel": 0, "runtime": 0, "system": 0}
    for p in packages:
        cat = p.get("category") or "system"
        if cat in counts:
            counts[cat] += 1
        else:
            counts["system"] += 1
    return counts


def _save_cache(payload):
    try:
        cache_path = _get_cache_file()
        tmp_path = f"{cache_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, cache_path)
    except OSError:
        pass


def load_cached_updates():
    cache_path = _get_cache_file()
    if not os.path.isfile(cache_path):
        return None
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("packages"), list):
            data["reboot_required"] = is_reboot_required()
            data["reboot_pkgs"] = get_reboot_required_packages()
            return data
    except (OSError, ValueError, TypeError):
        pass
    return None


def _run_cmd_streaming(cmd, env=None, timeout=900):
    """
    Execute a command non-interactively and yield live events:
    ('line', text), ('tick', None), or ('done', (returncode, tail_lines)).
    """
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
        errors="replace",
    )
    q = queue.Queue()

    def _reader():
        try:
            for raw in proc.stdout:
                line = raw.strip()
                if line:
                    q.put(("line", line))
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            q.put(("eof", None))

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    tail = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                raise subprocess.TimeoutExpired(cmd, timeout)

            try:
                kind, payload = q.get(timeout=min(2.0, remaining))
            except queue.Empty:
                yield ("tick", None)
                continue

            if kind == "eof":
                break

            tail.append(payload)
            if len(tail) > 40:
                tail.pop(0)
            yield ("line", payload)

        rc = proc.wait(timeout=15)
        t.join(timeout=2)
        yield ("done", (rc, tail))
    finally:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except Exception:
                pass


def list_upgradable_packages(run_apt_update=False, update_timeout=180):
    """
    Inspect upgradable APT packages and persist cache.
    Set run_apt_update=True to run `apt-get update` before listing.
    """
    apt_supported = bool(shutil.which("apt-get") or shutil.which("apt"))
    checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if not apt_supported:
        return {
            "supported": False,
            "packages": [],
            "counts": _build_counts([]),
            "update_available": False,
            "checked_at": checked_at,
            "apt_update_ok": False,
            "apt_update_error": "APT package manager is not available on this system.",
            "reboot_required": is_reboot_required(),
            "reboot_pkgs": get_reboot_required_packages(),
        }

    env = _non_interactive_env()
    apt_update_ok = True
    apt_update_error = ""

    if run_apt_update and shutil.which("apt-get"):
        try:
            upd = subprocess.run(
                ["apt-get", "update"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=update_timeout,
            )
            if upd.returncode != 0:
                apt_update_ok = False
                apt_update_error = (upd.stderr or upd.stdout or f"apt-get update exited with {upd.returncode}").strip()
        except subprocess.TimeoutExpired:
            apt_update_ok = False
            apt_update_error = f"apt-get update timed out after {update_timeout}s."
        except Exception as e:
            apt_update_ok = False
            apt_update_error = str(e)

    packages = []
    parsed_ok = False
    if shutil.which("apt"):
        try:
            res = subprocess.run(
                ["apt", "list", "--upgradable"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=60,
            )
            if res.returncode == 0:
                packages = _parse_apt_list_upgradable(res.stdout)
                parsed_ok = True
        except Exception:
            pass

    if not parsed_ok and shutil.which("apt-get"):
        try:
            res = subprocess.run(
                ["apt-get", "-s", "upgrade"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=60,
            )
            if res.returncode == 0:
                packages = _parse_apt_get_sim_upgrade(res.stdout)
                parsed_ok = True
        except Exception:
            pass

    counts = _build_counts(packages)
    payload = {
        "supported": True,
        "packages": packages,
        "counts": counts,
        "update_available": counts["total"] > 0,
        "checked_at": checked_at,
        "apt_update_ok": apt_update_ok,
        "apt_update_error": apt_update_error,
        "reboot_required": is_reboot_required(),
        "reboot_pkgs": get_reboot_required_packages(),
    }
    _save_cache(payload)
    return payload


def get_os_updates_summary(refresh=False, run_apt_update=False):
    """Return lightweight summary dict for the Admin Dashboard card."""
    data = None if refresh else load_cached_updates()
    if data is None:
        data = list_upgradable_packages(run_apt_update=run_apt_update)
    counts = data.get("counts") or _build_counts(data.get("packages") or [])
    os_info = get_os_info()
    return {
        "supported": bool(data.get("supported", True)),
        "update_available": counts.get("total", 0) > 0,
        "total_count": counts.get("total", 0),
        "security_count": counts.get("security", 0),
        "kernel_count": counts.get("kernel", 0),
        "runtime_count": counts.get("runtime", 0),
        "system_count": counts.get("system", 0),
        "checked_at": data.get("checked_at") or "Never",
        "reboot_required": bool(data.get("reboot_required", is_reboot_required())),
        "os_name": os_info.get("pretty_name", "Linux"),
        "kernel": os_info.get("kernel", ""),
    }


def _emit(progress, message, error=False, success=False, detail="", extra=None):
    payload = {
        "progress": max(0, min(100, int(progress))),
        "message": message,
        "error": error,
        "success": success,
    }
    if detail:
        payload["detail"] = detail
    if extra:
        payload.update(extra)
    return json.dumps(payload) + "\n"


def apt_update_stream_generator():
    """Live NDJSON stream running `apt-get update` and refreshing the upgradable package list."""
    if not shutil.which("apt-get"):
        yield _emit(100, "apt-get is not available on this server.", error=True)
        return

    if not _APT_LOCK.acquire(blocking=False):
        yield _emit(100, "Another APT update/upgrade task is already running. Please wait for it to finish.", error=True)
        return

    try:
        env = _non_interactive_env()
        yield _emit(5, "Starting apt-get update...")

        rc = 1
        tail = []
        progress = 10
        hit_count = 0
        for ev, data in _run_cmd_streaming(["apt-get", "update"], env=env, timeout=240):
            if ev == "line":
                if data.startswith(("Hit:", "Get:", "Ign:")):
                    hit_count += 1
                    progress = min(78, 10 + hit_count * 4)
                    yield _emit(progress, "Refreshing package lists...", detail=data)
                elif data.startswith("Reading package lists"):
                    progress = max(progress, 82)
                    yield _emit(progress, "Reading package lists...", detail=data)
                else:
                    yield _emit(progress, "Refreshing package lists...", detail=data)
            elif ev == "tick":
                progress = min(78, progress + 1)
                yield _emit(progress, "Waiting for repository response...")
            elif ev == "done":
                rc, tail = data

        if rc != 0:
            err_tail = "; ".join(tail[-4:]) if tail else f"apt-get update exited with code {rc}"
            yield _emit(85, f"apt-get update failed: {err_tail}", error=True, detail=err_tail)
            return

        yield _emit(90, "Scanning upgradable packages...")
        refreshed = list_upgradable_packages(run_apt_update=False)
        counts = refreshed.get("counts") or _build_counts([])
        msg = (
            f"Package lists updated. {counts['total']} update(s) available"
            + (f" ({counts['security']} security)." if counts["security"] else ".")
            if counts["total"] > 0
            else "Package lists updated. System is completely up to date!"
        )
        yield _emit(
            100,
            msg,
            success=True,
            extra={
                "packages": refreshed.get("packages", []),
                "counts": counts,
                "checked_at": refreshed.get("checked_at", ""),
                "reboot_required": refreshed.get("reboot_required", False),
                "reboot_pkgs": refreshed.get("reboot_pkgs", []),
            },
        )
    except subprocess.TimeoutExpired:
        yield _emit(100, "apt-get update timed out.", error=True)
    except Exception as e:
        yield _emit(100, f"Error running apt-get update: {str(e)}", error=True)
    finally:
        _APT_LOCK.release()


def _reload_isolated_php_if_upgraded(pkg_names):
    """Restart active isolated user PHP-FPM pools for any upgraded phpX.Y packages."""
    versions = set()
    for pkg in pkg_names:
        m = re.match(r"^php(\d+\.\d+)(?:-|$)", pkg)
        if m:
            versions.add(m.group(1))
    if not versions:
        return 0
    restarted = 0
    try:
        import isolation_mgr
        for ver in sorted(versions):
            restarted += isolation_mgr.reload_all_user_php_fpm(version=ver, restart=True)
    except Exception:
        pass
    return restarted


def apt_upgrade_stream_generator(mode="all", selected_packages=None):
    """
    Live NDJSON stream for upgrading packages via APT.
    mode:
      - 'all'      -> `apt-get upgrade -y` (safe non-interactive config preservation)
      - 'security' -> `--only-upgrade` all currently upgradable security packages
      - 'selected' -> `--only-upgrade` validated packages from `selected_packages`
    """
    if not shutil.which("apt-get"):
        yield _emit(100, "apt-get is not available on this server.", error=True)
        return

    if mode not in ("all", "security", "selected"):
        yield _emit(100, f"Invalid upgrade mode: {mode}", error=True)
        return

    if not _APT_LOCK.acquire(blocking=False):
        yield _emit(100, "Another APT update/upgrade task is already running. Please wait for it to finish.", error=True)
        return

    dpkg_opts = [
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "-o", "Acquire::Retries=3",
    ]

    try:
        env = _non_interactive_env()
        yield _emit(4, "Inspecting current upgradable packages...")
        current_data = list_upgradable_packages(run_apt_update=False)
        available_map = {p["name"]: p for p in current_data.get("packages", [])}

        target_pkgs = []
        if mode == "all":
            target_pkgs = list(available_map.keys())
            if not target_pkgs:
                yield _emit(
                    100,
                    "No upgradable packages available. System is already up to date!",
                    success=True,
                    extra={
                        "packages": [],
                        "counts": _build_counts([]),
                        "checked_at": current_data.get("checked_at", ""),
                        "reboot_required": current_data.get("reboot_required", False),
                        "reboot_pkgs": current_data.get("reboot_pkgs", []),
                    },
                )
                return
            cmd = ["apt-get", "upgrade", "-y"] + dpkg_opts
            label = f"Upgrading all {len(target_pkgs)} package(s)..."
        elif mode == "security":
            target_pkgs = [p["name"] for p in current_data.get("packages", []) if p.get("is_security")]
            if not target_pkgs:
                yield _emit(
                    100,
                    "No security updates pending.",
                    success=True,
                    extra={
                        "packages": current_data.get("packages", []),
                        "counts": current_data.get("counts", _build_counts([])),
                        "checked_at": current_data.get("checked_at", ""),
                        "reboot_required": current_data.get("reboot_required", False),
                        "reboot_pkgs": current_data.get("reboot_pkgs", []),
                    },
                )
                return
            cmd = ["apt-get", "install", "-y", "--only-upgrade"] + dpkg_opts + ["--"] + target_pkgs
            label = f"Applying {len(target_pkgs)} security update(s)..."
        else:
            raw_list = selected_packages or []
            if not isinstance(raw_list, list):
                yield _emit(100, "Invalid package selection list.", error=True)
                return
            cleaned = []
            seen = set()
            for item in raw_list:
                pkg = str(item or "").strip()
                if not pkg:
                    continue
                if not is_valid_package_name(pkg):
                    yield _emit(100, f"Invalid package name rejected: {pkg}", error=True)
                    return
                if pkg not in seen:
                    seen.add(pkg)
                    cleaned.append(pkg)
            if not cleaned:
                yield _emit(100, "No packages selected for update.", error=True)
                return
            if available_map:
                unknown = [p for p in cleaned if p not in available_map]
                if unknown:
                    yield _emit(
                        100,
                        f"Package(s) not in current upgradable list: {', '.join(unknown[:5])}. Refresh the list first.",
                        error=True,
                    )
                    return
            target_pkgs = cleaned
            cmd = ["apt-get", "install", "-y", "--only-upgrade"] + dpkg_opts + ["--"] + target_pkgs
            label = (
                f"Updating {target_pkgs[0]}..."
                if len(target_pkgs) == 1
                else f"Updating {len(target_pkgs)} selected package(s)..."
            )

        yield _emit(8, label, detail=f"$ {' '.join(cmd)}")

        total_expected = max(1, len(target_pkgs))
        downloaded = 0
        unpacked = 0
        configured = 0
        progress = 10
        stage = label
        rc = 1
        tail = []

        for ev, data in _run_cmd_streaming(cmd, env=env, timeout=900):
            if ev == "line":
                if data.startswith("Reading package lists"):
                    progress = max(progress, 12)
                    stage = "Reading package lists..."
                elif data.startswith("Building dependency tree"):
                    progress = max(progress, 15)
                    stage = "Resolving dependencies..."
                elif data.startswith("Get:"):
                    downloaded += 1
                    progress = max(progress, min(42, 16 + int((downloaded / total_expected) * 26)))
                    stage = f"Downloading packages ({min(downloaded, total_expected)}/{total_expected})..."
                elif data.startswith("Fetched "):
                    progress = max(progress, 45)
                    stage = "Download complete. Preparing to unpack..."
                elif data.startswith("Preconfiguring packages"):
                    progress = max(progress, 48)
                    stage = "Preconfiguring packages..."
                elif data.startswith("Unpacking "):
                    unpacked += 1
                    progress = max(progress, min(72, 48 + int((unpacked / total_expected) * 24)))
                    pkg_hint = data.split()[1] if len(data.split()) > 1 else "package"
                    stage = f"Unpacking {pkg_hint} ({min(unpacked, total_expected)}/{total_expected})..."
                elif data.startswith("Setting up "):
                    configured += 1
                    progress = max(progress, min(90, 72 + int((configured / total_expected) * 18)))
                    pkg_hint = data.split()[2] if len(data.split()) > 2 else "package"
                    stage = f"Configuring {pkg_hint} ({min(configured, total_expected)}/{total_expected})..."
                elif data.startswith("Processing triggers"):
                    progress = max(progress, 92)
                    stage = "Processing system triggers..."
                yield _emit(progress, stage, detail=data)
            elif ev == "tick":
                progress = min(92, progress + 1)
                yield _emit(progress, stage)
            elif ev == "done":
                rc, tail = data

        if rc != 0:
            err_tail = "; ".join(tail[-5:]) if tail else f"apt-get exited with code {rc}"
            yield _emit(progress, f"Upgrade failed: {err_tail}", error=True, detail=err_tail)
            return

        yield _emit(95, "Refreshing updated package status...")
        iso_restarted = _reload_isolated_php_if_upgraded(target_pkgs)
        refreshed = list_upgradable_packages(run_apt_update=False)
        counts = refreshed.get("counts") or _build_counts([])
        reboot_req = bool(refreshed.get("reboot_required", False))

        msg = (
            f"Completed successfully! Updated {len(target_pkgs)} package(s)."
            + (f" Restarted {iso_restarted} isolated PHP-FPM pool(s)." if iso_restarted else "")
            + (f" {counts['total']} update(s) remaining." if counts["total"] > 0 else " System is now up to date.")
            + (" System reboot recommended." if reboot_req else "")
        )
        yield _emit(
            100,
            msg,
            success=True,
            extra={
                "packages": refreshed.get("packages", []),
                "counts": counts,
                "checked_at": refreshed.get("checked_at", ""),
                "reboot_required": reboot_req,
                "reboot_pkgs": refreshed.get("reboot_pkgs", []),
            },
        )
    except subprocess.TimeoutExpired:
        yield _emit(100, "APT upgrade timed out after 15 minutes. Check /var/log/apt/term.log.", error=True)
    except Exception as e:
        yield _emit(100, f"Upgrade error: {str(e)}", error=True)
    finally:
        _APT_LOCK.release()


def trigger_server_reboot(delay_seconds=2):
    """
    Schedule a clean detached server reboot after `delay_seconds` so the HTTP response completes.
    Refuses to reboot while an APT update/upgrade task holds `_APT_LOCK`.
    """
    if _APT_LOCK.locked():
        return False, "Cannot reboot while an APT update/upgrade task is actively running."

    try:
        delay = max(1, min(30, int(delay_seconds)))
    except (TypeError, ValueError):
        delay = 2

    if shutil.which("systemctl"):
        cmd = ["bash", "-c", f"sleep {delay} && systemctl reboot"]
    elif shutil.which("shutdown"):
        cmd = ["bash", "-c", f"sleep {delay} && shutdown -r now"]
    elif shutil.which("reboot"):
        cmd = ["bash", "-c", f"sleep {delay} && reboot"]
    else:
        return False, "No reboot command (systemctl/shutdown/reboot) found on this system."

    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True, f"Server reboot scheduled in {delay} second(s). Reconnect shortly."
    except Exception as e:
        return False, f"Failed to schedule reboot: {str(e)}"


# ---------------------------------------------------------------------------
# Scheduled Security / Kernel Auto-Updates & Notifications
# ---------------------------------------------------------------------------

AUTOUPDATE_CRON_MARKER = "# Lite-cPanel OS Security Auto-Update"
AUTOUPDATE_SCHEDULE_PRESETS = {
    "daily_02": ("Daily at 2:00 AM", "0 2 * * *"),
    "daily_03": ("Daily at 3:00 AM (Recommended)", "0 3 * * *"),
    "daily_04": ("Daily at 4:00 AM", "0 4 * * *"),
    "weekly_sun_03": ("Weekly (Sunday at 3:00 AM)", "0 3 * * 0"),
    "weekly_sat_03": ("Weekly (Saturday at 3:00 AM)", "0 3 * * 6"),
}

_DEFAULT_AUTOUPDATE = {
    "enabled": False,
    "schedule_preset": "daily_03",
    "include_kernel": False,
    "auto_reboot": False,
    "reboot_window_hour": 3,
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "notify_email": "",
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_pass": "",
    "smtp_tls": True,
}


def _get_autoupdate_config_path():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "os_autoupdate.json")


def get_autoupdate_settings():
    cfg = dict(_DEFAULT_AUTOUPDATE)
    path = _get_autoupdate_config_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in cfg:
                    if k in data:
                        cfg[k] = data[k]
        except (OSError, ValueError, TypeError):
            pass
    return cfg


def _sync_autoupdate_cron(enabled, schedule_preset):
    try:
        from cron_mgr import get_raw_crontab, write_raw_crontab
    except Exception:
        return False, "Cron manager unavailable."

    lines = get_raw_crontab()
    filtered = []
    skip_next = False
    for line in lines:
        if line.strip() == AUTOUPDATE_CRON_MARKER:
            skip_next = True
            continue
        if skip_next:
            skip_next = False
            continue
        if "run_os_autoupdate.py" in line:
            continue
        filtered.append(line)

    if enabled:
        _, cron_expr = AUTOUPDATE_SCHEDULE_PRESETS.get(schedule_preset, AUTOUPDATE_SCHEDULE_PRESETS["daily_03"])
        app_dir = os.path.dirname(os.path.abspath(__file__))
        venv_py = os.path.join(os.path.dirname(app_dir), "venv", "bin", "python3")
        py_bin = venv_py if os.path.exists(venv_py) else "python3"
        runner = os.path.join(app_dir, "run_os_autoupdate.py")
        filtered.append(AUTOUPDATE_CRON_MARKER)
        filtered.append(f"{cron_expr} {py_bin} {runner} >> /var/log/lite-cpanel-autoupdate.log 2>&1")

    ok = write_raw_crontab(filtered)
    return ok, ("Auto-update schedule synced to crontab." if ok else "Failed to update crontab.")


def save_autoupdate_settings(submitted):
    current = get_autoupdate_settings()
    updated = dict(current)

    for bkey in ("enabled", "include_kernel", "auto_reboot", "smtp_tls"):
        if bkey in submitted:
            updated[bkey] = submitted[bkey] in (True, 1, "1", "true", "on", "yes")

    preset = str(submitted.get("schedule_preset", updated["schedule_preset"])).strip()
    if preset not in AUTOUPDATE_SCHEDULE_PRESETS:
        return False, "Invalid auto-update schedule preset."
    updated["schedule_preset"] = preset

    try:
        win_h = int(submitted.get("reboot_window_hour", updated["reboot_window_hour"]))
        if not (0 <= win_h <= 23):
            raise ValueError()
        updated["reboot_window_hour"] = win_h
    except (TypeError, ValueError):
        return False, "Reboot window hour must be between 0 and 23."

    try:
        smtp_port = int(submitted.get("smtp_port", updated["smtp_port"]) or 587)
        if not (1 <= smtp_port <= 65535):
            raise ValueError()
        updated["smtp_port"] = smtp_port
    except (TypeError, ValueError):
        return False, "SMTP port must be between 1 and 65535."

    for text_key in ("telegram_chat_id", "notify_email", "smtp_host", "smtp_user"):
        if text_key in submitted:
            updated[text_key] = str(submitted.get(text_key) or "").strip()[:160]

    # Preserve existing secrets if left blank on save
    for secret_key in ("telegram_bot_token", "smtp_pass"):
        if secret_key in submitted:
            val = str(submitted.get(secret_key) or "").strip()
            if val:
                updated[secret_key] = val[:256]

    path = _get_autoupdate_config_path()
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(updated, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

    cron_ok, cron_msg = _sync_autoupdate_cron(updated["enabled"], updated["schedule_preset"])
    if not cron_ok:
        return True, f"Settings saved, but crontab sync warned: {cron_msg}"
    return True, "Scheduled OS auto-update settings saved."


def send_update_notification(subject, body, settings=None):
    """Send update/reboot summary via Telegram Bot API and/or SMTP email."""
    import smtplib
    import urllib.parse
    import urllib.request
    from email.message import EmailMessage

    cfg = settings or get_autoupdate_settings()
    sent = []
    errors = []

    token = (cfg.get("telegram_bot_token") or "").strip()
    chat_id = (cfg.get("telegram_chat_id") or "").strip()
    if token and chat_id:
        try:
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            data = urllib.parse.urlencode({"chat_id": chat_id, "text": f"{subject}\n\n{body}"}).encode("utf-8")
            req = urllib.request.Request(url, data=data, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    sent.append("Telegram")
                else:
                    errors.append(f"Telegram HTTP {resp.status}")
        except Exception as e:
            errors.append(f"Telegram: {str(e)}")

    email_to = (cfg.get("notify_email") or "").strip()
    smtp_host = (cfg.get("smtp_host") or "").strip()
    if email_to and smtp_host:
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = (cfg.get("smtp_user") or f"noreply@{os.uname().nodename}").strip()
            msg["To"] = email_to
            msg.set_content(body)
            port = int(cfg.get("smtp_port") or 587)
            with smtplib.SMTP(smtp_host, port, timeout=12) as srv:
                if cfg.get("smtp_tls", True):
                    srv.starttls()
                if cfg.get("smtp_user") and cfg.get("smtp_pass"):
                    srv.login(cfg["smtp_user"], cfg["smtp_pass"])
                srv.send_message(msg)
            sent.append("Email")
        except Exception as e:
            errors.append(f"Email: {str(e)}")

    if not sent and not errors:
        return False, "No Telegram or Email notification destination is configured."
    if errors and not sent:
        return False, "; ".join(errors)
    msg = f"Sent via {', '.join(sent)}."
    if errors:
        msg += f" Warnings: {'; '.join(errors)}"
    return True, msg

