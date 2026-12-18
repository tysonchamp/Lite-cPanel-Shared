"""Lite-cPanel to Lite-cPanel server & account migration engine.

Supports:
1. Direct SSH Server-to-Server transfer (CWP-to-CWP style pull from old server).
2. Portable .tar.gz Migration Bundle export and import for offline/air-gapped moves.
"""

import grp
import gzip
import ipaddress
import json
import logging
import os
import pwd
import re
import shlex
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
import traceback
import uuid
from datetime import datetime

from hosting_mgr import (
    DB_PATH as HOSTING_DB_PATH,
    VALID_MAIN_DOMAIN_TYPES,
    _get_conn as _get_hosting_conn,
    add_plan,
    allocate_docker_port,
    allocate_nextjs_port,
    get_docker_port,
    get_nextjs_port,
    get_plans,
    get_users,
    update_plan,
)
from security_mgr import validate_input
import backup_mgr
import cicd_mgr
import cron_mgr
import database_mgr
import dns_mgr
import domains_mgr
import ftp_mgr
import isolation_mgr
import mongodb_mgr
import php_mgr
import user_cleanup_mgr

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if os.geteuid() == 0:
    MIGRATION_DATA_DIR = "/var/lib/lite-cpanel/migration"
    MIGRATION_BUNDLES_DIR = "/backup/migrations"
    MIGRATION_LOG_FILE = "/var/log/lite-cpanel-migration.log"
else:
    MIGRATION_DATA_DIR = os.path.join(BASE_DIR, "data", "migration")
    MIGRATION_BUNDLES_DIR = os.path.join(BASE_DIR, "data", "migrations")
    MIGRATION_LOG_FILE = os.path.join(BASE_DIR, "data", "lite-cpanel-migration.log")

MIGRATION_KEY_PATH = os.path.join(MIGRATION_DATA_DIR, "id_ed25519")
MIGRATION_PUBKEY_PATH = os.path.join(MIGRATION_DATA_DIR, "id_ed25519.pub")
KNOWN_HOSTS_PATH = os.path.join(MIGRATION_DATA_DIR, "known_hosts")

MANIFEST_VERSION = 1

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
_SAFE_SSH_USER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")
_SAFE_BUNDLE_RE = re.compile(r"^[A-Za-z0-9._-]+\.(?:tar\.gz|tgz)$")
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
_SAFE_PLAN_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")

_JOBS = {}
_JOBS_LOCK = threading.Lock()


def _ensure_migration_dirs():
    os.makedirs(MIGRATION_DATA_DIR, mode=0o700, exist_ok=True)
    os.makedirs(MIGRATION_BUNDLES_DIR, mode=0o750, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chmod(MIGRATION_DATA_DIR, 0o700)
        except OSError:
            pass


def _append_log(msg, job_id=None):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        os.makedirs(os.path.dirname(MIGRATION_LOG_FILE), exist_ok=True)
        with open(MIGRATION_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass

    if job_id:
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["logs"].append(line)
                if len(job["logs"]) > 2000:
                    job["logs"] = job["logs"][-2000:]


def get_migration_log_tail(max_lines=250):
    if not os.path.exists(MIGRATION_LOG_FILE):
        return ""
    try:
        with open(MIGRATION_LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        return "".join(lines[-max_lines:])
    except OSError as exc:
        return f"Unable to read migration log: {exc}"


def _update_job(job_id, **fields):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job.update(fields)


def _prune_old_jobs(max_jobs=25):
    with _JOBS_LOCK:
        if len(_JOBS) <= max_jobs:
            return
        ordered = sorted(_JOBS.items(), key=lambda kv: kv[1].get("created_at", 0))
        for jid, info in ordered:
            if len(_JOBS) <= max_jobs:
                break
            if info.get("status") in ("completed", "failed"):
                _JOBS.pop(jid, None)


def get_job_status(job_id):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return None
        copy = dict(job)
        copy["logs"] = list(job.get("logs", []))
        copy["results"] = list(job.get("results", []))
        copy["warnings"] = list(job.get("warnings", []))
        return copy


def get_or_create_migration_ssh_key(regenerate=False):
    """Return (ok, public_key_str, message) for this server's Ed25519 migration keypair."""
    _ensure_migration_dirs()
    if regenerate:
        for p in (MIGRATION_KEY_PATH, MIGRATION_PUBKEY_PATH):
            if os.path.exists(p):
                os.remove(p)

    if not os.path.exists(MIGRATION_KEY_PATH) or not os.path.exists(MIGRATION_PUBKEY_PATH):
        try:
            subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "lite-cpanel-migration",
                    "-f",
                    MIGRATION_KEY_PATH,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            os.chmod(MIGRATION_KEY_PATH, 0o600)
            os.chmod(MIGRATION_PUBKEY_PATH, 0o644)
        except Exception as exc:
            return False, "", f"Failed to generate SSH keypair: {exc}"

    try:
        with open(MIGRATION_PUBKEY_PATH, "r", encoding="utf-8") as f:
            pub = f.read().strip()
        return True, pub, "Migration SSH key ready."
    except OSError as exc:
        return False, "", f"Unable to read migration public key: {exc}"


def validate_ssh_params(host, port=22, ssh_user="root", auth_mode="password", password="", private_key=""):
    """Validate SSH connection inputs without logging sensitive credentials."""
    host = (host or "").strip()
    if not host or host.startswith("-") or not _SAFE_HOST_RE.match(host):
        return False, None, "Invalid source server IP or hostname."

    try:
        port_num = int(port or 22)
    except (TypeError, ValueError):
        return False, None, "SSH port must be a valid integer (1-65535)."
    if port_num < 1 or port_num > 65535:
        return False, None, "SSH port must be between 1 and 65535."

    ssh_user = (ssh_user or "root").strip()
    if not _SAFE_SSH_USER_RE.match(ssh_user) or ssh_user.startswith("-"):
        return False, None, "Invalid SSH username."

    auth_mode = (auth_mode or "password").strip()
    if auth_mode not in ("password", "private_key", "server_key"):
        return False, None, "Unsupported SSH authentication mode."

    if auth_mode == "password":
        if not password:
            return False, None, "SSH password is required for password authentication."
        if "\x00" in password or "\n" in password or "\r" in password:
            return False, None, "SSH password contains invalid control characters."
    elif auth_mode == "private_key":
        if not (private_key or "").strip():
            return False, None, "SSH private key is required."
    elif auth_mode == "server_key":
        ok, _, msg = get_or_create_migration_ssh_key()
        if not ok:
            return False, None, msg

    return True, {
        "host": host,
        "port": port_num,
        "ssh_user": ssh_user,
        "auth_mode": auth_mode,
        "password": password,
        "private_key": private_key,
    }, ""


class _SSHContext:
    """Secure context manager for non-interactive SSH & rsync transfers."""

    def __init__(self, params, reset_host_key=False):
        self.host = params["host"]
        self.port = params["port"]
        self.ssh_user = params["ssh_user"]
        self.auth_mode = params["auth_mode"]
        self.password = params.get("password", "")
        self.private_key = params.get("private_key", "")
        self.reset_host_key = bool(reset_host_key)
        self._tmp_dir = None
        self._askpass_path = None
        self._key_path = None

    def __enter__(self):
        _ensure_migration_dirs()
        self._tmp_dir = tempfile.mkdtemp(prefix="lite_mig_ssh_")
        os.chmod(self._tmp_dir, 0o700)

        if self.reset_host_key and os.path.exists(KNOWN_HOSTS_PATH):
            for target in (self.host, f"[{self.host}]:{self.port}"):
                subprocess.run(
                    ["ssh-keygen", "-R", target, "-f", KNOWN_HOSTS_PATH],
                    capture_output=True,
                    text=True,
                )

        if self.auth_mode == "password":
            self._askpass_path = os.path.join(self._tmp_dir, "askpass.sh")
            with open(self._askpass_path, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nprintf '%s\\n' \"$LITE_MIG_SSH_PASS\"\n")
            os.chmod(self._askpass_path, 0o700)
        elif self.auth_mode == "private_key":
            self._key_path = os.path.join(self._tmp_dir, "id_mig")
            key_text = self.private_key.replace("\r\n", "\n").strip() + "\n"
            with open(self._key_path, "w", encoding="utf-8") as f:
                f.write(key_text)
            os.chmod(self._key_path, 0o600)
        elif self.auth_mode == "server_key":
            self._key_path = MIGRATION_KEY_PATH
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._tmp_dir and os.path.isdir(self._tmp_dir):
            shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def _base_ssh_options(self):
        opts = [
            "-p",
            str(self.port),
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=6",
            "-o",
            f"UserKnownHostsFile={KNOWN_HOSTS_PATH}",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        if self.auth_mode == "password":
            opts.extend([
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "NumberOfPasswordPrompts=1",
            ])
        else:
            opts.extend([
                "-i",
                self._key_path,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
            ])
        return opts

    def _build_env(self):
        env = os.environ.copy()
        if self.auth_mode == "password":
            env["DISPLAY"] = "lite-cpanel:0"
            env["SSH_ASKPASS"] = self._askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["LITE_MIG_SSH_PASS"] = self.password
        return env

    @property
    def target(self):
        return f"{self.ssh_user}@{self.host}"

    def run_ssh(self, remote_cmd, stdin_data=None, timeout=300):
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        return subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self._build_env(),
            start_new_session=True,
        )

    def run_remote_python(self, py_script, args_dict=None, timeout=300):
        """Execute a Python 3 script over SSH with JSON arguments injected cleanly."""
        args_json = json.dumps(args_dict or {})
        payload = f"import json\n_MIG_ARGS = json.loads({args_json!r})\n" + py_script
        return self.run_ssh("python3 -", stdin_data=payload, timeout=timeout)

    def pull_tar_stream(self, remote_dir, local_dir, timeout=1800):
        """Stream a remote directory via `tar` over SSH and safely extract locally."""
        os.makedirs(local_dir, exist_ok=True)
        remote_cmd = f"tar -czf - -C {shlex.quote(remote_dir)} ."
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._build_env(),
            start_new_session=True,
        )
        tmp_tgz = os.path.join(self._tmp_dir, f"stream_{uuid.uuid4().hex[:8]}.tar.gz")
        try:
            with open(tmp_tgz, "wb") as out_f:
                shutil.copyfileobj(proc.stdout, out_f, length=1024 * 1024)
            _, stderr_bytes = proc.communicate(timeout=timeout)
            if proc.returncode != 0:
                err = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"SSH tar stream failed: {err or f'exit {proc.returncode}'}")
            _safe_extract_tar(tmp_tgz, local_dir)
        finally:
            if os.path.exists(tmp_tgz):
                os.remove(tmp_tgz)

    def pull_directory(self, remote_dir, local_dir, excludes=None, timeout=3600):
        """Sync remote_dir to local_dir via rsync (or tar-over-SSH fallback)."""
        os.makedirs(local_dir, exist_ok=True)
        excludes = excludes or []
        if shutil.which("rsync"):
            ssh_rsh = " ".join(["ssh"] + [shlex.quote(x) for x in self._base_ssh_options()])
            cmd = [
                "rsync",
                "-a",
                "--numeric-ids",
                "-e",
                ssh_rsh,
            ]
            for pat in excludes:
                cmd.extend(["--exclude", pat])
            src = remote_dir.rstrip("/") + "/"
            dst = local_dir.rstrip("/") + "/"
            cmd.extend([f"{self.target}:{src}", dst])
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self._build_env(),
                start_new_session=True,
            )
            if res.returncode == 0:
                return True, "rsync completed"
            # Partial vanish codes (23/24) are sometimes harmless for live logs/tmp, fallback on hard rsync failure
            if res.returncode == 24:
                return True, "rsync completed (some transient files vanished during transfer)"
            err = (res.stderr or res.stdout or "").strip()
            # If rsync isn't installed on remote server (code 127), fall back to tar stream
            if res.returncode != 127 and "rsync: command not found" not in err:
                return False, f"rsync failed (exit {res.returncode}): {err}"

        # Fallback: tar stream over SSH
        exclude_args = " ".join(f"--exclude={shlex.quote(p)}" for p in excludes)
        remote_cmd = f"tar {exclude_args} -czf - -C {shlex.quote(remote_dir)} ."
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._build_env(),
            start_new_session=True,
        )
        tmp_tgz = os.path.join(self._tmp_dir, f"home_{uuid.uuid4().hex[:8]}.tar.gz")
        try:
            with open(tmp_tgz, "wb") as out_f:
                shutil.copyfileobj(proc.stdout, out_f, length=1024 * 1024)
            _, stderr_bytes = proc.communicate(timeout=timeout)
            if proc.returncode != 0:
                err = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                return False, f"tar transfer failed: {err}"
            _safe_extract_tar(tmp_tgz, local_dir, preserve_symlinks=True)
            return True, "tar transfer completed"
        finally:
            if os.path.exists(tmp_tgz):
                os.remove(tmp_tgz)


def _safe_extract_tar(archive_path, dest_dir, preserve_symlinks=False):
    """Extract tar/tar.gz archive safely, blocking Zip/Tar-Slip traversal."""
    dest_abs = os.path.abspath(dest_dir)
    os.makedirs(dest_abs, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            raw_name = member.name.replace("\\", "/")
            raw_parts = raw_name.split("/")
            if os.path.isabs(raw_name) or ".." in raw_parts:
                raise ValueError(f"Unsafe archive member path blocked: {member.name}")
            rel = raw_name[2:] if raw_name.startswith("./") else raw_name
            if not rel or rel == ".":
                continue
            target_path = os.path.abspath(os.path.join(dest_abs, rel))
            if os.path.commonpath([dest_abs, target_path]) != dest_abs:
                raise ValueError(f"Archive path escapes destination: {member.name}")
            if not preserve_symlinks and (member.issym() or member.islnk()):
                raise ValueError(f"Unexpected link in metadata archive: {member.name}")
        # Members are explicitly validated above; opt out of Python 3.14's 'data' filter
        # so preserve_symlinks=True and source permissions remain consistent across Python 3.12 and 3.14.
        extract_kwargs = {"members": members}
        if hasattr(tarfile, "fully_trusted_filter"):
            extract_kwargs["filter"] = "fully_trusted"
        tf.extractall(dest_abs, **extract_kwargs)


# ---------------------------------------------------------------------------
# Self-contained remote scripts (work on any old Lite-cPanel server via SSH)
# ---------------------------------------------------------------------------

_REMOTE_SCAN_SCRIPT = r"""
import json, os, pwd, re, shutil, socket, sqlite3, subprocess

DB_PATH = "/var/lib/lite-cpanel/hosting.db"

def run_cmd(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception:
        return None

def dir_size_bytes(path):
    if not os.path.isdir(path):
        return 0
    res = run_cmd(["du", "-sb", path])
    if res and res.returncode == 0 and res.stdout.strip():
        try:
            return int(res.stdout.strip().split()[0])
        except ValueError:
            pass
    return 0

def detect_primary_ip():
    res = run_cmd(["ip", "-4", "route", "get", "1.1.1.1"])
    if res and res.returncode == 0:
        m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", res.stdout)
        if m:
            return m.group(1)
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return ""

def detect_os():
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
    return "Linux"

def detect_php_versions():
    vers = []
    if os.path.isdir("/etc/php"):
        for d in sorted(os.listdir("/etc/php")):
            if re.match(r"^\d+\.\d+$", d):
                vers.append(d)
    default_php = ""
    res = run_cmd(["php", "-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"])
    if res and res.returncode == 0:
        default_php = res.stdout.strip()
    return vers, default_php

def read_pureftpd_users():
    users = set()
    for pf in ("/etc/pure-ftpd/pureftpd.passwd", "/etc/pureftpd.passwd"):
        if os.path.exists(pf):
            try:
                with open(pf) as f:
                    for line in f:
                        if line.strip() and ":" in line:
                            users.add(line.split(":", 1)[0].strip())
            except Exception:
                pass
    return users

def count_user_crons(username, is_isolated):
    if is_isolated:
        cnt = 0
        unit_dir = "/etc/systemd/system"
        if os.path.isdir(unit_dir):
            prefix = f"lite-cron-{username}-"
            for fn in os.listdir(unit_dir):
                if fn.startswith(prefix) and fn.endswith(".timer"):
                    cnt += 1
        return cnt
    res = run_cmd(["crontab", "-u", username, "-l"])
    if res and res.returncode == 0:
        return len([l for l in res.stdout.splitlines() if l.strip() and not l.strip().startswith("#")])
    return 0

def load_cicd_repos():
    for path in ("/var/lib/lite-cpanel/cicd/repos.json",):
        if os.path.exists(path):
            try:
                with open(path) as f:
                    return json.load(f)
            except Exception:
                pass
    return {}

def scan_vhosts():
    vhosts = {}
    for base, is_nginx in (("/etc/nginx/sites-available", True), ("/etc/apache2/sites-available", False)):
        if not os.path.isdir(base):
            continue
        for fn in os.listdir(base):
            if fn in ("default", "000-default.conf", "default-ssl.conf", "default-modsecurity.conf"):
                continue
            if is_nginx:
                dom = fn
            else:
                dom = fn[:-len("-le-ssl.conf")] if fn.endswith("-le-ssl.conf") else fn.replace(".conf", "")
            fp = os.path.join(base, fn)
            if not os.path.isfile(fp):
                continue
            try:
                content = open(fp, errors="replace").read()
            except Exception:
                content = ""
            vtype = "domains"
            if "# NEXTJS_APP" in content:
                vtype = "nextjs_apps"
            elif "# DOCKER_APP" in content:
                vtype = "docker_apps"
            info = vhosts.setdefault(dom, {"domain": dom, "type": vtype, "has_ssl": False})
            if vtype != "domains":
                info["type"] = vtype
            if os.path.exists(f"/etc/letsencrypt/live/{dom}/fullchain.pem"):
                info["has_ssl"] = True
    return vhosts

result = {
    "ok": True,
    "is_root": os.geteuid() == 0,
    "has_hosting_db": os.path.exists(DB_PATH),
    "server": {
        "hostname": socket.gethostname(),
        "os": detect_os(),
        "ip": detect_primary_ip(),
        "php_versions": [],
        "default_php": "",
        "has_mysql": shutil.which("mysqldump") is not None or shutil.which("mariadb-dump") is not None,
        "has_mongodb": shutil.which("mongod") is not None,
        "has_bind9": shutil.which("named") is not None,
        "has_pureftpd": shutil.which("pure-pw") is not None,
        "has_nginx": shutil.which("nginx") is not None,
        "has_apache": shutil.which("apache2") is not None,
        "has_docker": shutil.which("docker") is not None,
        "has_rsync": shutil.which("rsync") is not None,
    },
    "plans": {},
    "accounts": [],
    "admin_domains": [],
    "root_dns_zones": [],
    "dns_settings": {},
    "isolation_settings": {},
    "has_backup_config": os.path.exists("/var/lib/lite-cpanel/backup_config.json"),
    "has_csf": os.path.isdir("/etc/csf"),
}

php_vers, def_php = detect_php_versions()
result["server"]["php_versions"] = php_vers
result["server"]["default_php"] = def_php

if not os.path.exists(DB_PATH):
    result["ok"] = False
    result["error"] = "Lite-cPanel hosting.db not found at /var/lib/lite-cpanel/hosting.db on remote server."
    print(json.dumps(result))
    raise SystemExit(0)

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cur = conn.cursor()

for row in cur.execute("SELECT * FROM plans").fetchall():
    keys = row.keys()
    result["plans"][row["name"]] = {
        "max_domains": row["max_domains"],
        "max_databases": row["max_databases"],
        "max_mongodb": row["max_mongodb"] if "max_mongodb" in keys else 0,
        "max_nextjs": row["max_nextjs"],
        "max_docker": row["max_docker"] if "max_docker" in keys else 0,
        "cpu_quota_percent": row["cpu_quota_percent"] if "cpu_quota_percent" in keys else 100,
        "memory_max_mb": row["memory_max_mb"] if "memory_max_mb" in keys else 1024,
        "tasks_max": row["tasks_max"] if "tasks_max" in keys else 128,
        "io_weight": row["io_weight"] if "io_weight" in keys else 100,
    }

iso_map = {}
try:
    for row in cur.execute("SELECT * FROM user_isolation"):
        iso_map[row["username"]] = bool(row["isolated"])
except Exception:
    pass

try:
    for row in cur.execute("SELECT key, value FROM isolation_settings"):
        result["isolation_settings"][row["key"]] = row["value"]
except Exception:
    pass

try:
    for row in cur.execute("SELECT key, value FROM dns_settings"):
        result["dns_settings"][row["key"]] = row["value"]
except Exception:
    pass

dns_by_owner = {}
try:
    for row in cur.execute("SELECT domain, owner_username FROM dns_zones"):
        owner = row["owner_username"] or "root"
        dns_by_owner.setdefault(owner, []).append(row["domain"])
except Exception:
    pass

res_map = {}
for row in cur.execute("SELECT username, resource_type, resource_name FROM user_resources"):
    res_map.setdefault(row["username"], {}).setdefault(row["resource_type"], []).append(row["resource_name"])

all_vhosts = scan_vhosts()
ftp_users = read_pureftpd_users()
cicd_repos = load_cicd_repos()
owned_domains = set()

for row in cur.execute("SELECT * FROM users"):
    uname = row["username"]
    keys = row.keys()
    main_dom = row["main_domain"] if "main_domain" in keys else ""
    main_type = row["main_domain_type"] if "main_domain_type" in keys and row["main_domain_type"] else "domains"
    ures = res_map.get(uname, {})
    user_doms = set(ures.get("domains", []) + ures.get("nextjs_apps", []) + ures.get("docker_apps", []))
    if main_dom:
        user_doms.add(main_dom)
    owned_domains.update(user_doms)

    home_dir = f"/home/{uname}"
    is_iso = iso_map.get(uname, False)
    ssl_count = sum(1 for d in user_doms if os.path.exists(f"/etc/letsencrypt/live/{d}/fullchain.pem"))
    cicd_count = sum(
        1 for r in cicd_repos.values()
        if r.get("owner") == uname or os.path.abspath(r.get("target_dir", "")).startswith(home_dir + "/")
    )

    result["accounts"].append({
        "username": uname,
        "plan": row["plan_name"],
        "main_domain": main_dom or "",
        "main_domain_type": main_type,
        "domains": sorted(user_doms),
        "databases": ures.get("databases", []),
        "mongodb": ures.get("mongodb", []),
        "nextjs_apps": ures.get("nextjs_apps", []),
        "docker_apps": ures.get("docker_apps", []),
        "isolated": is_iso,
        "home_bytes": dir_size_bytes(home_dir),
        "has_ftp": uname in ftp_users,
        "ssl_count": ssl_count,
        "dns_zones": sorted(dns_by_owner.get(uname, [])),
        "cron_count": count_user_crons(uname, is_iso),
        "cicd_count": cicd_count,
    })

for dom, vinfo in sorted(all_vhosts.items()):
    if dom not in owned_domains:
        result["admin_domains"].append({
            "domain": dom,
            "type": vinfo["type"],
            "has_ssl": vinfo["has_ssl"],
            "doc_root_exists": os.path.isdir(f"/var/www/{dom}"),
        })

result["root_dns_zones"] = sorted(dns_by_owner.get("root", []))
conn.close()
print(json.dumps(result))
"""


_REMOTE_EXPORT_SCRIPT = r"""
import grp, json, os, pwd, re, shutil, socket, sqlite3, subprocess, tempfile

STAGING_DIR = _MIG_ARGS["staging_dir"]
SELECTED_USERS = set(_MIG_ARGS.get("users") or [])
SELECTED_PLANS = set(_MIG_ARGS.get("plans") or [])
SELECTED_ADMIN_DOMAINS = set(_MIG_ARGS.get("admin_domains") or [])
OPTS = _MIG_ARGS.get("options") or {}

DB_PATH = "/var/lib/lite-cpanel/hosting.db"

def ensure_dir(p):
    os.makedirs(p, exist_ok=True)
    return p

def get_mysql_cnf():
    pw = ""
    if os.path.exists("/var/lib/lite-cpanel/.passwords"):
        for line in open("/var/lib/lite-cpanel/.passwords", errors="replace"):
            if line.startswith("MySQL Root Password:"):
                pw = line.split(":", 1)[1].strip()
                break
    sock = None
    for s in ("/var/run/mysqld/mysqld.sock", "/tmp/mysql.sock"):
        if os.path.exists(s):
            sock = s
            break
    fd, path = tempfile.mkstemp(prefix="mig_my_", suffix=".cnf")
    lines = ["[client]", "user=root"]
    if pw:
        esc = pw.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'password="{esc}"')
    if sock:
        lines.append(f"socket={sock}")
    else:
        lines.append("host=localhost")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return path

def run_mysql_query(cnf_path, sql):
    cli = shutil.which("mysql") or shutil.which("mariadb")
    if not cli:
        return None
    res = subprocess.run([cli, f"--defaults-extra-file={cnf_path}", "-N", "-B", "-e", sql], capture_output=True, text=True)
    if res.returncode != 0:
        return None
    return res.stdout

def dump_mysql_db(cnf_path, db_name, out_gz_path):
    dumper = shutil.which("mysqldump") or shutil.which("mariadb-dump")
    if not dumper:
        return False, "mysqldump not found"
    cmd = [
        dumper,
        f"--defaults-extra-file={cnf_path}",
        "--single-transaction",
        "--quick",
        "--routines",
        "--triggers",
        "--events",
        db_name,
    ]
    import gzip
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with gzip.open(out_gz_path, "wb") as gz_f:
        shutil.copyfileobj(proc.stdout, gz_f, length=1024 * 1024)
    _, err = proc.communicate()
    if proc.returncode != 0:
        if os.path.exists(out_gz_path):
            os.remove(out_gz_path)
        return False, err.decode("utf-8", errors="replace").strip()
    return True, "ok"

def export_mysql_users_for_dbs(cnf_path, username, dbs):
    if not dbs:
        return []
    users_data = []
    seen = set()
    dbs_sql = ",".join("'" + d.replace("'", "''") + "'" for d in dbs)
    like_prefix = (username + "_%").replace("'", "''")
    raw = run_mysql_query(
        cnf_path,
        f"SELECT DISTINCT User, Host FROM mysql.db WHERE Db IN ({dbs_sql}) "
        f"UNION SELECT DISTINCT User, Host FROM mysql.user WHERE User LIKE '{like_prefix}'"
    )
    if not raw:
        return []
    sys_users = {"root", "mysql", "mariadb.sys", "mysql.sys", "mysql.session", "mysql.infoschema", "debian-sys-maint", "admin", "phpmyadmin"}
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        u, h = parts[0].strip(), parts[1].strip()
        if not u or u.lower() in sys_users or (u, h) in seen:
            continue
        seen.add((u, h))
        u_esc = u.replace("'", "''")
        h_esc = h.replace("'", "''")
        cu_raw = run_mysql_query(cnf_path, f"SHOW CREATE USER '{u_esc}'@'{h_esc}'")
        gr_raw = run_mysql_query(cnf_path, f"SHOW GRANTS FOR '{u_esc}'@'{h_esc}'")
        create_sql = cu_raw.strip().splitlines()[0] if cu_raw and cu_raw.strip() else ""
        grants = []
        if gr_raw:
            for gline in gr_raw.splitlines():
                g = gline.strip()
                if g and not g.upper().startswith("GRANT USAGE ON *.*"):
                    grants.append(g)
        users_data.append({
            "user": u,
            "host": h,
            "create_sql": create_sql,
            "grants": grants,
        })
    return users_data

def collect_vhosts_for_domain(domain):
    out = {}
    candidates = {
        "nginx": f"/etc/nginx/sites-available/{domain}",
        "apache": f"/etc/apache2/sites-available/{domain}.conf",
        "apache_ssl": f"/etc/apache2/sites-available/{domain}-le-ssl.conf",
    }
    for kind, p in candidates.items():
        if os.path.isfile(p):
            enabled_dir = "/etc/nginx/sites-enabled" if kind == "nginx" else "/etc/apache2/sites-enabled"
            out[kind] = {
                "filename": os.path.basename(p),
                "enabled": os.path.lexists(os.path.join(enabled_dir, os.path.basename(p))),
                "content": open(p, "r", encoding="utf-8", errors="replace").read(),
            }
    return out

def copy_ssl_for_domain(domain, ssl_dst_root):
    copied = False
    live_dir = f"/etc/letsencrypt/live/{domain}"
    arch_dir = f"/etc/letsencrypt/archive/{domain}"
    ren_file = f"/etc/letsencrypt/renewal/{domain}.conf"
    if os.path.isdir(arch_dir):
        dst_arch = os.path.join(ssl_dst_root, "archive", domain)
        shutil.copytree(arch_dir, dst_arch, symlinks=False, dirs_exist_ok=True)
        copied = True
    if os.path.isdir(live_dir):
        dst_live = os.path.join(ssl_dst_root, "live", domain)
        os.makedirs(dst_live, exist_ok=True)
        for fn in os.listdir(live_dir):
            src_f = os.path.join(live_dir, fn)
            if os.path.islink(src_f):
                target = os.readlink(src_f)
                # Store symlink target name (e.g., ../../archive/domain/fullchain1.pem)
                open(os.path.join(dst_live, fn + ".symlink"), "w").write(target)
                copied = True
            elif os.path.isfile(src_f):
                shutil.copy2(src_f, os.path.join(dst_live, fn))
                copied = True
    if os.path.isfile(ren_file):
        os.makedirs(os.path.join(ssl_dst_root, "renewal"), exist_ok=True)
        shutil.copy2(ren_file, os.path.join(ssl_dst_root, "renewal", f"{domain}.conf"))
        copied = True
    return copied

def collect_cron_jobs(username, is_isolated):
    jobs = []
    if is_isolated:
        unit_dir = "/etc/systemd/system"
        prefix = f"lite-cron-{username}-"
        if os.path.isdir(unit_dir):
            for fn in sorted(os.listdir(unit_dir)):
                if not (fn.startswith(prefix) and fn.endswith(".timer")):
                    continue
                t_txt = open(os.path.join(unit_dir, fn), errors="replace").read()
                svc_fn = fn[:-6] + ".service"
                s_path = os.path.join(unit_dir, svc_fn)
                if not os.path.isfile(s_path):
                    continue
                s_txt = open(s_path, errors="replace").read()
                sched = ""
                cmd = ""
                for ln in t_txt.splitlines():
                    if ln.startswith("# Lite-cPanel-Cron:"):
                        sched = ln.split(":", 1)[1].strip()
                for ln in s_txt.splitlines():
                    if ln.startswith("# Lite-cPanel-Cmd:"):
                        cmd = ln.split(":", 1)[1].strip()
                if sched and cmd:
                    jobs.append({"schedule": sched, "command": cmd})
        if jobs:
            return jobs
    res = subprocess.run(["crontab", "-u", username, "-l"], capture_output=True, text=True)
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("@"):
                parts = s.split(None, 1)
                if len(parts) == 2:
                    jobs.append({"schedule": parts[0], "command": parts[1]})
            else:
                parts = s.split(None, 5)
                if len(parts) == 6:
                    jobs.append({"schedule": " ".join(parts[:5]), "command": parts[5]})
    return jobs

ensure_dir(STAGING_DIR)
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cur = conn.cursor()

manifest = {
    "version": 1,
    "exported_at": subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True).stdout.strip(),
    "source_hostname": socket.gethostname(),
    "source_ip": "",
    "plans": {},
    "accounts": [],
    "admin_domains": [],
    "root_dns_zones": [],
    "dns_settings": {},
    "isolation_settings": {},
    "server_extras": {},
    "warnings": [],
}

ip_res = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True)
if ip_res.returncode == 0:
    m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", ip_res.stdout)
    if m:
        manifest["source_ip"] = m.group(1)

all_plans = {}
for row in cur.execute("SELECT * FROM plans").fetchall():
    keys = row.keys()
    all_plans[row["name"]] = {
        "max_domains": row["max_domains"],
        "max_databases": row["max_databases"],
        "max_mongodb": row["max_mongodb"] if "max_mongodb" in keys else 0,
        "max_nextjs": row["max_nextjs"],
        "max_docker": row["max_docker"] if "max_docker" in keys else 0,
        "cpu_quota_percent": row["cpu_quota_percent"] if "cpu_quota_percent" in keys else 100,
        "memory_max_mb": row["memory_max_mb"] if "memory_max_mb" in keys else 1024,
        "tasks_max": row["tasks_max"] if "tasks_max" in keys else 128,
        "io_weight": row["io_weight"] if "io_weight" in keys else 100,
    }

for pname in SELECTED_PLANS:
    if pname in all_plans:
        manifest["plans"][pname] = all_plans[pname]

if OPTS.get("include_isolation_settings"):
    try:
        for row in cur.execute("SELECT key, value FROM isolation_settings"):
            manifest["isolation_settings"][row["key"]] = row["value"]
    except Exception:
        pass

if OPTS.get("include_dns_settings"):
    try:
        for row in cur.execute("SELECT key, value FROM dns_settings"):
            manifest["dns_settings"][row["key"]] = row["value"]
    except Exception:
        pass

def export_dns_zone(domain):
    z = cur.execute("SELECT * FROM dns_zones WHERE domain = ?", (domain,)).fetchone()
    if not z:
        return None
    recs = []
    for r in cur.execute("SELECT name, type, value, ttl, priority, weight, port FROM dns_records WHERE zone_id = ?", (z["id"],)).fetchall():
        recs.append({
            "name": r["name"],
            "type": r["type"],
            "value": r["value"],
            "ttl": r["ttl"],
            "priority": r["priority"],
            "weight": r["weight"],
            "port": r["port"],
        })
    return {
        "domain": z["domain"],
        "owner_username": z["owner_username"],
        "serial": z["serial"],
        "refresh": z["refresh"],
        "retry": z["retry"],
        "expire": z["expire"],
        "minimum_ttl": z["minimum_ttl"],
        "primary_ns": z["primary_ns"],
        "hostmaster_email": z["hostmaster_email"],
        "enabled": z["enabled"],
        "records": recs,
    }

if OPTS.get("include_root_dns"):
    try:
        for row in cur.execute("SELECT domain FROM dns_zones WHERE owner_username = 'root' OR owner_username IS NULL").fetchall():
            zobj = export_dns_zone(row["domain"])
            if zobj:
                manifest["root_dns_zones"].append(zobj)
    except Exception:
        pass

if OPTS.get("include_backup_config") and os.path.isfile("/var/lib/lite-cpanel/backup_config.json"):
    try:
        manifest["server_extras"]["backup_config"] = json.load(open("/var/lib/lite-cpanel/backup_config.json"))
    except Exception:
        pass

if OPTS.get("include_csf"):
    csf_data = {}
    for fn in ("csf.allow", "csf.deny", "csf.ignore"):
        fp = f"/etc/csf/{fn}"
        if os.path.isfile(fp):
            csf_data[fn] = open(fp, "r", errors="replace").read()
    if csf_data:
        manifest["server_extras"]["csf"] = csf_data

mysql_cnf = get_mysql_cnf() if OPTS.get("transfer_mysql", True) else None
ssl_root = ensure_dir(os.path.join(STAGING_DIR, "ssl"))

# Load Pure-FTPd passwd lines
pureftpd_lines = []
for pf in ("/etc/pure-ftpd/pureftpd.passwd", "/etc/pureftpd.passwd"):
    if os.path.isfile(pf):
        pureftpd_lines = open(pf, "r", errors="replace").read().splitlines()
        break

# Load CI/CD repos
cicd_repos = {}
cicd_file = "/var/lib/lite-cpanel/cicd/repos.json"
if os.path.isfile(cicd_file):
    try:
        cicd_repos = json.load(open(cicd_file))
    except Exception:
        cicd_repos = {}

iso_rows = {}
try:
    for r in cur.execute("SELECT username, isolated, strict_php, mode FROM user_isolation"):
        iso_rows[r["username"]] = {"isolated": bool(r["isolated"]), "strict_php": bool(r["strict_php"]), "mode": r["mode"] or "systemd"}
except Exception:
    pass

next_ports = {}
try:
    for r in cur.execute("SELECT domain, port FROM nextjs_ports"):
        next_ports[r["domain"]] = r["port"]
except Exception:
    pass

dock_ports = {}
try:
    for r in cur.execute("SELECT domain, port FROM docker_ports"):
        dock_ports[r["domain"]] = r["port"]
except Exception:
    pass

for urow in cur.execute("SELECT * FROM users").fetchall():
    uname = urow["username"]
    if SELECTED_USERS and uname not in SELECTED_USERS:
        continue
    ukeys = urow.keys()
    plan_name = urow["plan_name"]
    if plan_name in all_plans:
        manifest["plans"][plan_name] = all_plans[plan_name]

    main_dom = urow["main_domain"] if "main_domain" in ukeys else ""
    main_type = urow["main_domain_type"] if "main_domain_type" in ukeys and urow["main_domain_type"] else "domains"

    resources = {"domains": [], "databases": [], "mongodb": [], "nextjs_apps": [], "docker_apps": []}
    for rr in cur.execute("SELECT resource_type, resource_name FROM user_resources WHERE username = ?", (uname,)).fetchall():
        rt = rr["resource_type"]
        if rt in resources:
            resources[rt].append(rr["resource_name"])

    shadow_hash = ""
    if OPTS.get("preserve_passwords", True) and os.path.isfile("/etc/shadow"):
        try:
            with open("/etc/shadow", "r", encoding="utf-8", errors="replace") as sf:
                for sline in sf:
                    if sline.startswith(uname + ":"):
                        sp_pw = sline.split(":", 2)[1].strip()
                        if sp_pw.startswith("$"):
                            shadow_hash = sp_pw
                        break
        except Exception:
            pass

    all_doms = sorted(set(resources["domains"] + resources["nextjs_apps"] + resources["docker_apps"] + ([main_dom] if main_dom else [])))

    vhosts = {}
    for d in all_doms:
        vhosts[d] = collect_vhosts_for_domain(d)
        if OPTS.get("transfer_ssl", True):
            copy_ssl_for_domain(d, ssl_root)

    # MySQL dumps + users
    mysql_info = {"dumps": [], "users": []}
    if OPTS.get("transfer_mysql", True) and mysql_cnf and resources["databases"]:
        my_dir = ensure_dir(os.path.join(STAGING_DIR, "mysql", uname))
        for db in resources["databases"]:
            out_gz = os.path.join(my_dir, f"{db}.sql.gz")
            ok, msg = dump_mysql_db(mysql_cnf, db, out_gz)
            if ok:
                mysql_info["dumps"].append({"db": db, "file": f"mysql/{uname}/{db}.sql.gz"})
            else:
                manifest["warnings"].append(f"MySQL dump failed for {db}: {msg}")
        mysql_info["users"] = export_mysql_users_for_dbs(mysql_cnf, uname, resources["databases"])

    # MongoDB dumps
    mongo_info = {"dumps": [], "users": []}
    if OPTS.get("transfer_mongodb", True) and resources["mongodb"] and shutil.which("mongodump"):
        mg_dir = ensure_dir(os.path.join(STAGING_DIR, "mongodb", uname))
        for mdb in resources["mongodb"]:
            arc = os.path.join(mg_dir, f"{mdb}.archive.gz")
            res = subprocess.run(["mongodump", f"--db={mdb}", f"--archive={arc}", "--gzip"], capture_output=True, text=True)
            if res.returncode == 0 and os.path.isfile(arc):
                mongo_info["dumps"].append({"db": mdb, "file": f"mongodb/{uname}/{mdb}.archive.gz"})
            else:
                manifest["warnings"].append(f"MongoDB dump failed for {mdb}: {res.stderr.strip()}")
        # Export MongoDB users metadata via mongosh/python if available
        try:
            import pymongo
            cli = pymongo.MongoClient("mongodb://127.0.0.1:27017/", serverSelectionTimeoutMS=2000)
            for mdb in resources["mongodb"]:
                uinfo = cli[mdb].command("usersInfo")
                for udoc in uinfo.get("users", []):
                    mongo_info["users"].append({"db": mdb, "user": udoc.get("user"), "roles": udoc.get("roles", [])})
        except Exception:
            pass

    # Pure-FTPd lines matching username or /home/<uname>/
    ftp_entries = []
    if OPTS.get("transfer_ftp", True):
        for ln in pureftpd_lines:
            if not ln.strip() or ":" not in ln:
                continue
            parts = ln.split(":")
            ftp_u = parts[0].strip()
            ftp_dir = parts[5].strip() if len(parts) >= 6 else ""
            if ftp_u == uname or ftp_dir.startswith(f"/home/{uname}/") or ftp_dir == f"/home/{uname}":
                sftp_enabled = False
                try:
                    ps = subprocess.run(["passwd", "-S", ftp_u], capture_output=True, text=True)
                    p_parts = ps.stdout.split()
                    if len(p_parts) >= 2 and p_parts[1] in ("P", "PS"):
                        sftp_enabled = True
                except Exception:
                    pass
                ftp_entries.append({"line": ln, "username": ftp_u, "directory": ftp_dir.replace("/./", "/").rstrip("/"), "sftp_enabled": sftp_enabled})

    iso_info = iso_rows.get(uname, {"isolated": False, "strict_php": False, "mode": "systemd"})
    cron_jobs = collect_cron_jobs(uname, iso_info["isolated"]) if OPTS.get("transfer_cron", True) else []

    dns_zones = []
    if OPTS.get("transfer_dns", True):
        try:
            for zr in cur.execute("SELECT domain FROM dns_zones WHERE owner_username = ?", (uname,)).fetchall():
                zobj = export_dns_zone(zr["domain"])
                if zobj:
                    dns_zones.append(zobj)
        except Exception:
            pass

    cicd_list = []
    if OPTS.get("transfer_cicd", True):
        cicd_keys_dst = ensure_dir(os.path.join(STAGING_DIR, "cicd_keys"))
        for rid, rdata in cicd_repos.items():
            tdir = os.path.abspath(rdata.get("target_dir", "")) if rdata.get("target_dir") else ""
            if rdata.get("owner") == uname or tdir.startswith(f"/home/{uname}/"):
                cicd_list.append(rdata)
                kpath = rdata.get("ssh_key_path") or f"/var/lib/lite-cpanel/cicd/keys/{rid}"
                for kp in (kpath, kpath + ".pub"):
                    if kp and os.path.isfile(kp):
                        shutil.copy2(kp, os.path.join(cicd_keys_dst, os.path.basename(kp)))

    acc_ports_next = {d: next_ports[d] for d in all_doms if d in next_ports}
    acc_ports_dock = {d: dock_ports[d] for d in all_doms if d in dock_ports}

    manifest["accounts"].append({
        "username": uname,
        "plan": plan_name,
        "main_domain": main_dom or "",
        "main_domain_type": main_type,
        "has_home": os.path.isdir(f"/home/{uname}"),
        "shadow_hash": shadow_hash,
        "resources": resources,
        "nextjs_ports": acc_ports_next,
        "docker_ports": acc_ports_dock,
        "isolation": iso_info,
        "vhosts": vhosts,
        "mysql": mysql_info,
        "mongodb": mongo_info,
        "ftp_entries": ftp_entries,
        "cron_jobs": cron_jobs,
        "dns_zones": dns_zones,
        "cicd_repos": cicd_list,
    })

for dom in sorted(SELECTED_ADMIN_DOMAINS):
    vhosts = collect_vhosts_for_domain(dom)
    if OPTS.get("transfer_ssl", True):
        copy_ssl_for_domain(dom, ssl_root)
    manifest["admin_domains"].append({
        "domain": dom,
        "vhosts": vhosts,
        "nextjs_port": next_ports.get(dom),
        "docker_port": dock_ports.get(dom),
        "has_var_www": os.path.isdir(f"/var/www/{dom}"),
    })

if mysql_cnf and os.path.exists(mysql_cnf):
    os.remove(mysql_cnf)

conn.close()
with open(os.path.join(STAGING_DIR, "manifest.json"), "w", encoding="utf-8") as mf:
    json.dump(manifest, mf, indent=2)
print("EXPORT_OK")
"""


# ---------------------------------------------------------------------------
# Local Export (for Offline Migration Bundles)
# ---------------------------------------------------------------------------

def _run_local_export(staging_dir, selected_users, selected_plans, selected_admin_domains, options, log_fn):
    """Execute the shared exporter locally into staging_dir, plus copy /home & /var/www files for bundle."""
    args = {
        "staging_dir": staging_dir,
        "users": list(selected_users or []),
        "plans": list(selected_plans or []),
        "admin_domains": list(selected_admin_domains or []),
        "options": dict(options or {}),
    }
    ns = {"_MIG_ARGS": args}
    log_fn("Exporting account metadata, configs, SSL, DNS, and database dumps...")
    exec(compile(_REMOTE_EXPORT_SCRIPT, "<local_exporter>", "exec"), ns)

    manifest_path = os.path.join(staging_dir, "manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if options.get("transfer_files", True):
        homes_dir = os.path.join(staging_dir, "homes")
        os.makedirs(homes_dir, exist_ok=True)
        for acc in manifest.get("accounts", []):
            uname = acc["username"]
            src_home = f"/home/{uname}"
            if os.path.isdir(src_home):
                log_fn(f"Archiving home directory for '{uname}'...")
                dst_home = os.path.join(homes_dir, uname)
                shutil.copytree(src_home, dst_home, symlinks=True, dirs_exist_ok=True)

        www_dir = os.path.join(staging_dir, "var_www")
        for adm in manifest.get("admin_domains", []):
            dom = adm["domain"]
            src_w = f"/var/www/{dom}"
            if os.path.isdir(src_w):
                os.makedirs(www_dir, exist_ok=True)
                shutil.copytree(src_w, os.path.join(www_dir, dom), symlinks=True, dirs_exist_ok=True)

    return manifest


# ---------------------------------------------------------------------------
# Local Scan & Conflict Comparison
# ---------------------------------------------------------------------------

def get_local_export_catalog():
    """Return local plans, accounts, admin domains, and root DNS zones for bundle export UI."""
    plans = get_plans()
    users = get_users()
    owned_domains = set()
    accounts = []
    for uname, udata in sorted(users.items()):
        doms = set(udata.get("domains", []) + udata.get("nextjs_apps", []) + udata.get("docker_apps", []))
        if udata.get("main_domain"):
            doms.add(udata["main_domain"])
        owned_domains.update(doms)
        accounts.append({
            "username": uname,
            "plan": udata.get("plan", ""),
            "main_domain": udata.get("main_domain", ""),
            "main_domain_type": udata.get("main_domain_type", "domains"),
            "domains_count": len(doms),
            "mysql_count": len(udata.get("databases", [])),
            "mongodb_count": len(udata.get("mongodb", [])),
            "isolated": isolation_mgr.is_user_isolated(uname),
        })

    admin_domains = []
    for vh in domains_mgr.get_virtual_hosts():
        if vh["domain"] not in owned_domains and not vh.get("owner"):
            admin_domains.append(vh["domain"])

    root_dns_zones = [
        z["domain"] for z in dns_mgr.list_dns_zones()
        if (z.get("owner_username") or "root") == "root"
    ]
    return {
        "plans": list(plans.keys()),
        "accounts": accounts,
        "admin_domains": sorted(admin_domains),
        "root_dns_zones": sorted(root_dns_zones),
    }


def get_local_inventory():
    """Return local server facts, plans, users, domains, DBs, and DNS zones for conflict detection."""
    local_plans = set(get_plans().keys())
    local_users = set(get_users().keys())
    local_domains = set()
    for vh in domains_mgr.get_virtual_hosts():
        local_domains.add(vh["domain"])
    for uname, udata in get_users().items():
        if udata.get("main_domain"):
            local_domains.add(udata["main_domain"])
        for k in ("domains", "nextjs_apps", "docker_apps"):
            local_domains.update(udata.get(k, []) or [])

    local_dbs = set(database_mgr.get_databases())
    local_zones = {z["domain"] for z in dns_mgr.list_dns_zones()}
    return {
        "ip": dns_mgr.detect_server_public_ip() or "",
        "plans": local_plans,
        "users": local_users,
        "domains": local_domains,
        "databases": local_dbs,
        "dns_zones": local_zones,
        "php_versions": [v["version"] for v in php_mgr.get_installed_php_versions()],
        "default_php": php_mgr.get_default_php_version(),
        "has_mongodb": mongodb_mgr.check_mongodb_installed(),
        "has_bind9": dns_mgr.is_bind9_installed(),
        "has_pureftpd": ftp_mgr.check_pureftpd_installed(),
        "auto_isolate_new_users": bool(isolation_mgr.get_isolation_settings().get("auto_isolate_new_users")),
    }


def _annotate_conflicts(scan_data, local_inv):
    for acc in scan_data.get("accounts", []):
        uname = acc["username"]
        dom_conflicts = [d for d in acc.get("domains", []) if d in local_inv["domains"]]
        db_conflicts = [d for d in acc.get("databases", []) if d in local_inv["databases"]]
        acc["conflicts"] = {
            "user_exists": uname in local_inv["users"],
            "domains": dom_conflicts,
            "databases": db_conflicts,
        }
    plan_conflicts = {p: (p in local_inv["plans"]) for p in scan_data.get("plans", {})}
    scan_data["plan_conflicts"] = plan_conflicts
    scan_data["local_server"] = {
        "ip": local_inv["ip"],
        "php_versions": local_inv["php_versions"],
        "default_php": local_inv["default_php"],
        "has_mongodb": local_inv["has_mongodb"],
        "has_bind9": local_inv["has_bind9"],
        "has_pureftpd": local_inv["has_pureftpd"],
        "auto_isolate_new_users": local_inv["auto_isolate_new_users"],
    }
    return scan_data


def scan_remote_server(host, port=22, ssh_user="root", auth_mode="password", password="", private_key="", reset_host_key=False):
    """Connect to old Lite-cPanel server via SSH and return inventory + local conflict status."""
    ok, params, err = validate_ssh_params(host, port, ssh_user, auth_mode, password, private_key)
    if not ok:
        return False, None, err

    try:
        with _SSHContext(params, reset_host_key=reset_host_key) as ctx:
            res = ctx.run_ssh(
                "python3 -c 'import sys; print(sys.version_info[0])'",
                timeout=30,
            )
            if res.returncode != 0:
                err_msg = (res.stderr or res.stdout or "SSH connection failed").strip()
                return False, None, f"SSH connection failed: {err_msg}"

            scan_res = ctx.run_remote_python(_REMOTE_SCAN_SCRIPT, timeout=90)
            if scan_res.returncode != 0:
                err_msg = (scan_res.stderr or scan_res.stdout or "Remote scan failed").strip()
                return False, None, f"Remote scan failed: {err_msg}"

            data = json.loads(scan_res.stdout.strip().splitlines()[-1])
            if not data.get("ok"):
                return False, None, data.get("error", "Remote Lite-cPanel inspection failed.")
            if not data.get("is_root"):
                return False, None, "Connected SSH user does not have root privileges on the source server."

            local_inv = get_local_inventory()
            _annotate_conflicts(data, local_inv)
            return True, data, "Source server scanned successfully."
    except subprocess.TimeoutExpired:
        return False, None, "SSH connection timed out."
    except json.JSONDecodeError as exc:
        return False, None, f"Failed to parse remote server inventory: {exc}"
    except Exception as exc:
        return False, None, f"Scan error: {exc}"


# ---------------------------------------------------------------------------
# Import / Apply Engine (shared by SSH & Bundle transfers)
# ---------------------------------------------------------------------------

def _rewrite_ip_in_text(text, old_ip, new_ip):
    if not text or not old_ip or not new_ip or old_ip == new_ip:
        return text
    return re.sub(rf"(?<![0-9.]){re.escape(old_ip)}(?![0-9.])", new_ip, text)


def _adapt_vhost_content(content, port_remap=None, installed_php=None, default_php=None, old_ip=None, new_ip=None, warnings=None, domain=""):
    """Adapt proxy ports, PHP-FPM socket versions, and optional IP references in vhost configs."""
    if port_remap:
        old_p, new_p = port_remap
        if old_p and new_p and str(old_p) != str(new_p):
            content = re.sub(
                rf"(http://(?:127\.0\.0\.1|localhost)):{re.escape(str(old_p))}\b",
                rf"\g<1>:{new_p}",
                content,
            )

    if old_ip and new_ip and old_ip != new_ip:
        content = _rewrite_ip_in_text(content, old_ip, new_ip)

    if installed_php is not None and default_php:
        def _replace_php_sock(match):
            ver = match.group(1)
            if ver in installed_php or not default_php:
                return match.group(0)
            if warnings is not None:
                warnings.append(
                    f"[{domain}] PHP {ver} is not installed on target server; remapped socket to PHP {default_php}."
                )
            return match.group(0).replace(ver, default_php)

        content = re.sub(r"php(\d+\.\d+)-fpm\.sock", _replace_php_sock, content)
        content = re.sub(r"lite-php-fpm-[^/\s]+-(\d+\.\d+)\.sock", _replace_php_sock, content)

    return content


def _restore_ssl_certs_for_domain(domain, ssl_src_root, overwrite=False, log_fn=None):
    """Restore Let's Encrypt archive, live symlinks, and renewal config safely."""
    arch_src = os.path.join(ssl_src_root, "archive", domain)
    live_src = os.path.join(ssl_src_root, "live", domain)
    ren_src = os.path.join(ssl_src_root, "renewal", f"{domain}.conf")
    if not (os.path.isdir(arch_src) or os.path.isdir(live_src)):
        return False

    live_dst = os.path.join(user_cleanup_mgr.LETSENCRYPT_DIR, "live", domain)
    arch_dst = os.path.join(user_cleanup_mgr.LETSENCRYPT_DIR, "archive", domain)
    ren_dst = os.path.join(user_cleanup_mgr.LETSENCRYPT_DIR, "renewal", f"{domain}.conf")

    if os.path.exists(os.path.join(live_dst, "fullchain.pem")) and not overwrite:
        if log_fn:
            log_fn(f"SSL certificate for '{domain}' already exists locally; keeping existing.")
        return True

    if os.path.isdir(arch_src):
        os.makedirs(arch_dst, mode=0o755, exist_ok=True)
        shutil.copytree(arch_src, arch_dst, symlinks=False, dirs_exist_ok=True)

    if os.path.isdir(live_src):
        os.makedirs(live_dst, mode=0o755, exist_ok=True)
        for fn in os.listdir(live_src):
            src_f = os.path.join(live_src, fn)
            if fn.endswith(".symlink"):
                link_name = fn[:-len(".symlink")]
                dst_link = os.path.join(live_dst, link_name)
                target = open(src_f, "r", encoding="utf-8").read().strip()
                # Sanitize relative symlink target so it stays inside archive/<domain>/
                if target.startswith(f"../../archive/{domain}/") and ".." not in os.path.basename(target):
                    if os.path.lexists(dst_link):
                        os.remove(dst_link)
                    os.symlink(target, dst_link)
            else:
                shutil.copy2(src_f, os.path.join(live_dst, fn))

    if os.path.isfile(ren_src):
        os.makedirs(os.path.dirname(ren_dst), mode=0o755, exist_ok=True)
        shutil.copy2(ren_src, ren_dst)

    return True


def _write_vhosts_for_domain(domain, vhosts_dict, port_remap, installed_php, default_php, old_ip, new_ip, overwrite, warnings):
    """Write Nginx and Apache configs for a domain and enable symlinks safely."""
    for kind, vdata in (vhosts_dict or {}).items():
        filename = vdata.get("filename") or ""
        if not filename or "/" in filename or ".." in filename:
            continue
        content = _adapt_vhost_content(
            vdata.get("content", ""),
            port_remap=port_remap,
            installed_php=installed_php,
            default_php=default_php,
            old_ip=old_ip,
            new_ip=new_ip,
            warnings=warnings,
            domain=domain,
        )
        if kind == "nginx":
            avail_dir = user_cleanup_mgr.NGINX_SITES_AVAIL
            en_dir = user_cleanup_mgr.NGINX_SITES_ENABLED
        else:
            avail_dir = user_cleanup_mgr.APACHE_SITES_AVAIL
            en_dir = user_cleanup_mgr.APACHE_SITES_ENABLED

        if not os.path.isdir(avail_dir):
            continue
        avail_path = os.path.join(avail_dir, filename)
        en_path = os.path.join(en_dir, filename)
        if os.path.exists(avail_path) and not overwrite:
            continue
        with open(avail_path, "w", encoding="utf-8") as f:
            f.write(content)
        if vdata.get("enabled", True) and os.path.isdir(en_dir):
            # If SSL vhost references cert that wasn't transferred, skip enabling SSL conf to avoid breaking webserver startup
            if kind == "apache_ssl" or "443" in content:
                cert_path = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
                if "/etc/letsencrypt/live/" in content and not os.path.exists(cert_path):
                    warnings.append(f"[{domain}] SSL certificate missing; skipped enabling SSL vhost '{filename}'.")
                    continue
            if not os.path.lexists(en_path):
                os.symlink(avail_path, en_path)


def _restore_mysql_account_data(staging_dir, acc, overwrite, log_fn, warnings):
    """Import MySQL dumps and recreate exported MySQL users and grants."""
    mysql_info = acc.get("mysql") or {}
    dumps = mysql_info.get("dumps") or []
    users = mysql_info.get("users") or []
    if not dumps and not users:
        return

    conn = database_mgr.get_mysql_connection()
    if not conn:
        warnings.append(f"[{acc['username']}] MySQL/MariaDB server unavailable; skipped MySQL import.")
        return

    try:
        with conn.cursor() as cur:
            for item in dumps:
                db = item.get("db", "")
                if not db or not _DB_NAME_RE.match(db):
                    continue
                if overwrite:
                    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{db.replace('`', '``')}`")
                else:
                    cur.execute("SHOW DATABASES LIKE %s", (db,))
                    if cur.fetchone():
                        log_fn(f"MySQL database '{db}' already exists; skipping import (conflict=skip).")
                        continue
                    cur.execute(f"CREATE DATABASE `{db.replace('`', '``')}`")
        conn.commit()
    finally:
        conn.close()

    cnf_path = database_mgr._create_mysql_defaults_file()
    mysql_cli = shutil.which("mysql") or shutil.which("mariadb")
    try:
        for item in dumps:
            db = item.get("db", "")
            rel_file = item.get("file", "")
            src_path = os.path.abspath(os.path.join(staging_dir, rel_file))
            if os.path.commonpath([os.path.abspath(staging_dir), src_path]) != os.path.abspath(staging_dir):
                continue
            if not os.path.isfile(src_path) or not mysql_cli:
                continue
            log_fn(f"Importing MySQL database '{db}'...")
            proc = subprocess.Popen(
                [mysql_cli, f"--defaults-extra-file={cnf_path}", "--max-allowed-packet=512M", db],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                database_mgr._stream_source_to_mysql(src_path, proc.stdin, disable_fk=True)
                proc.stdin.close()
                _, err_b = proc.communicate(timeout=3600)
                if proc.returncode != 0:
                    err_txt = err_b.decode("utf-8", errors="replace").strip()
                    warnings.append(f"MySQL import warning for '{db}': {err_txt[:300]}")
            except Exception as exc:
                proc.kill()
                warnings.append(f"MySQL import failed for '{db}': {exc}")
    finally:
        if os.path.exists(cnf_path):
            os.remove(cnf_path)

    # Restore MySQL users & grants
    if users:
        conn = database_mgr.get_mysql_connection()
        if conn:
            try:
                with conn.cursor() as cur:
                    for uobj in users:
                        u = uobj.get("user", "")
                        h = uobj.get("host", "localhost")
                        if not u or database_mgr._is_system_user(u):
                            continue
                        create_sql = (uobj.get("create_sql") or "").strip()
                        if create_sql.upper().startswith("CREATE USER "):
                            if not create_sql.upper().startswith("CREATE USER IF NOT EXISTS "):
                                create_sql = "CREATE USER IF NOT EXISTS " + create_sql[len("CREATE USER "):]
                            try:
                                cur.execute(create_sql)
                            except Exception as exc:
                                # Fallback for MariaDB <-> MySQL hash format differences
                                warnings.append(f"Could not preserve exact MySQL auth plugin for '{u}'@'{h}': {exc}")
                                try:
                                    u_esc, h_esc = database_mgr._format_user_id_host(u, h)
                                    cur.execute(f"CREATE USER IF NOT EXISTS '{u_esc}'@'{h_esc}'")
                                except Exception:
                                    pass
                        for gsql in uobj.get("grants") or []:
                            try:
                                cur.execute(gsql.replace("%", "%%"))
                            except Exception as exc:
                                warnings.append(f"Grant replay warning for '{u}'@'{h}': {exc}")
                    cur.execute("FLUSH PRIVILEGES")
                conn.commit()
            finally:
                conn.close()


def _restore_mongodb_account_data(staging_dir, acc, overwrite, log_fn, warnings):
    """Import MongoDB archives and user metadata when MongoDB is running."""
    mg_info = acc.get("mongodb") or {}
    dumps = mg_info.get("dumps") or []
    if not dumps:
        return
    if not mongodb_mgr.check_mongodb_installed() or not shutil.which("mongorestore"):
        warnings.append(f"[{acc['username']}] MongoDB/mongorestore not installed on target server; skipped MongoDB restore.")
        return

    for item in dumps:
        db = item.get("db", "")
        rel_file = item.get("file", "")
        src_path = os.path.abspath(os.path.join(staging_dir, rel_file))
        if os.path.commonpath([os.path.abspath(staging_dir), src_path]) != os.path.abspath(staging_dir):
            continue
        if not os.path.isfile(src_path):
            continue
        log_fn(f"Restoring MongoDB database '{db}'...")
        cmd = ["mongorestore", "--gzip", f"--archive={src_path}", f"--nsInclude={db}.*"]
        if overwrite:
            cmd.append("--drop")
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        if res.returncode != 0:
            warnings.append(f"MongoDB restore warning for '{db}': {res.stderr.strip()[:250]}")

    # Note: usersInfo roles don't expose raw SCRAM secrets; create/ensure roles if possible or warn
    users = mg_info.get("users") or []
    if users:
        client = mongodb_mgr.get_mongo_client()
        if client:
            for udoc in users:
                mdb = udoc.get("db")
                uname = udoc.get("user")
                if mdb and uname:
                    try:
                        existing = client[mdb].command("usersInfo", uname).get("users", [])
                        if not existing:
                            warnings.append(
                                f"MongoDB user '{uname}' on '{mdb}' requires password reset in MongoDB Manager (SCRAM hashes are not exported by usersInfo)."
                            )
                    except Exception:
                        pass


def _restore_pureftpd_entries(username, ftp_entries, target_uid, target_gid, overwrite, warnings):
    """Restore Pure-FTPd virtual user entries in /etc/pure-ftpd/pureftpd.passwd."""
    if not ftp_entries or not ftp_mgr.check_pureftpd_installed():
        return
    passwd_file = "/etc/pure-ftpd/pureftpd.passwd"
    os.makedirs(os.path.dirname(passwd_file), exist_ok=True)
    existing_lines = []
    if os.path.isfile(passwd_file):
        with open(passwd_file, "r", encoding="utf-8", errors="replace") as f:
            existing_lines = f.read().splitlines()

    existing_map = {}
    ordered_keys = []
    for ln in existing_lines:
        if not ln.strip() or ":" not in ln:
            continue
        u = ln.split(":", 1)[0].strip()
        if u not in existing_map:
            ordered_keys.append(u)
        existing_map[u] = ln

    changed = False
    for entry in ftp_entries:
        ftp_u = entry.get("username", "")
        raw_line = entry.get("line", "")
        if not ftp_u or not raw_line or ":" not in raw_line:
            continue
        if ftp_u in existing_map and not overwrite:
            continue
        parts = raw_line.split(":")
        # pureftpd.passwd format: user:pw:uid:gid:gecos:dir:...
        if len(parts) >= 6:
            parts[2] = str(target_uid)
            parts[3] = str(target_gid)
            new_line = ":".join(parts)
            if ftp_u not in existing_map:
                ordered_keys.append(ftp_u)
            existing_map[ftp_u] = new_line
            changed = True

    if changed:
        with open(passwd_file, "w", encoding="utf-8") as f:
            for k in ordered_keys:
                f.write(existing_map[k] + "\n")
        os.chmod(passwd_file, 0o600)
        subprocess.run(["pure-pw", "mkdb", "/etc/pure-ftpd/pureftpd.pdb"], capture_output=True, text=True)
        subprocess.run(["systemctl", "restart", "pure-ftpd"], capture_output=True, text=True)


def _restore_dns_zone_obj(zobj, old_ip=None, new_ip=None, overwrite=False, warnings=None):
    """Restore a single DNS zone + records into hosting.db and write BIND9 zone file."""
    domain = dns_mgr.normalize_domain(zobj.get("domain", ""))
    if not domain:
        return False
    conn = dns_mgr._dns_conn()
    try:
        cur = conn.cursor()
        existing = cur.execute("SELECT id FROM dns_zones WHERE domain = ?", (domain,)).fetchone()
        if existing and not overwrite:
            return True

        if existing and overwrite:
            cur.execute("DELETE FROM dns_zones WHERE id = ?", (existing["id"],))

        cur.execute(
            """
            INSERT INTO dns_zones (
                domain, owner_username, serial, refresh, retry, expire, minimum_ttl,
                primary_ns, hostmaster_email, enabled
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                domain,
                zobj.get("owner_username") or "root",
                int(zobj.get("serial") or int(datetime.now().strftime("%Y%m%d01"))),
                int(zobj.get("refresh") or 3600),
                int(zobj.get("retry") or 1800),
                int(zobj.get("expire") or 1209600),
                int(zobj.get("minimum_ttl") or 3600),
                zobj.get("primary_ns") or "",
                zobj.get("hostmaster_email") or "",
                int(zobj.get("enabled") if zobj.get("enabled") is not None else 1),
            ),
        )
        zone_id = cur.lastrowid
        for rec in zobj.get("records") or []:
            val = rec.get("value", "")
            rtype = (rec.get("type") or "").upper()
            if rtype == "A" and old_ip and new_ip and val.strip() == old_ip.strip():
                val = new_ip.strip()
            cur.execute(
                """
                INSERT INTO dns_records (zone_id, name, type, value, ttl, priority, weight, port)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    zone_id,
                    rec.get("name", "@"),
                    rtype,
                    val,
                    int(rec.get("ttl") or 14400),
                    rec.get("priority"),
                    rec.get("weight"),
                    rec.get("port"),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    if dns_mgr.is_bind9_installed():
        zone_data, records, z_err = dns_mgr.get_zone_with_records(domain)
        if zone_data:
            ok, msg = dns_mgr._write_zone_and_sync_bind(zone_data, records, reload_service=False)
            if not ok and warnings is not None:
                warnings.append(f"DNS zone sync warning for '{domain}': {msg}")
        elif z_err and warnings is not None:
            warnings.append(f"DNS zone lookup warning for '{domain}': {z_err}")
    return True


def _restore_cicd_account_data(staging_dir, username, repos, overwrite):
    """Restore CI/CD repo configs and SSH deploy keys for a migrated account."""
    if not repos:
        return
    existing = cicd_mgr.get_cicd_repos()
    keys_src = os.path.join(staging_dir, "cicd_keys")
    cicd_mgr._ensure_directories()
    try:
        pw = pwd.getpwnam(username)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        uid = gid = 0

    for rdata in repos:
        rid = rdata.get("repo_id")
        if not rid:
            continue
        if rid in existing and not overwrite:
            continue
        # Copy keys if present
        for suffix in ("", ".pub"):
            src_k = os.path.join(keys_src, f"{rid}{suffix}")
            if os.path.isfile(src_k):
                dst_k = os.path.join(cicd_mgr.KEYS_DIR, f"{rid}{suffix}")
                shutil.copy2(src_k, dst_k)
                if os.geteuid() == 0:
                    os.chown(dst_k, uid, gid)
                    os.chmod(dst_k, 0o600 if suffix == "" else 0o644)
                rdata["ssh_key_path"] = os.path.join(cicd_mgr.KEYS_DIR, rid)
        cicd_mgr.save_cicd_repo(rdata)


def _fix_home_ownership(home_dir, username):
    """Recursively chown /home/<username> using lchown so symlinks don't leak permissions."""
    pw = pwd.getpwnam(username)
    uid, gid = pw.pw_uid, pw.pw_gid
    os.lchown(home_dir, uid, gid)
    os.chmod(home_dir, 0o711)
    for root, dirs, files in os.walk(home_dir, topdown=True, followlinks=False):
        for d in dirs:
            p = os.path.join(root, d)
            try:
                os.lchown(p, uid, gid)
            except OSError:
                pass
        for fn in files:
            p = os.path.join(root, fn)
            try:
                os.lchown(p, uid, gid)
            except OSError:
                pass
    pub_html = os.path.join(home_dir, "public_html")
    if os.path.isdir(pub_html):
        os.chmod(pub_html, 0o755)


def _apply_staging_to_local(
    staging_dir,
    manifest,
    options,
    ssh_ctx=None,
    job_id=None,
    progress_base=20,
    progress_span=75,
):
    """Apply exported staging payload (from SSH or bundle) onto this server."""
    warnings = []
    results = []
    overwrite = options.get("conflict_mode", "skip") == "overwrite"
    old_ip = (manifest.get("source_ip") or "").strip()
    new_ip = (options.get("new_ip") or "").strip() if options.get("rewrite_ip", True) else ""

    def log(msg, prog=None, step=None):
        _append_log(msg, job_id=job_id)
        if job_id:
            upd = {}
            if prog is not None:
                upd["progress"] = int(prog)
            if step is not None:
                upd["current_step"] = step
            if upd:
                _update_job(job_id, **upd)

    local_inv = get_local_inventory()
    installed_php = set(local_inv["php_versions"])
    default_php = local_inv["default_php"]

    # 1. Hosting Plans
    plans = manifest.get("plans") or {}
    if plans:
        log(f"Syncing {len(plans)} hosting plan(s)...", step="Importing hosting plans")
        existing_plans = get_plans()
        for pname, pdata in plans.items():
            if not _SAFE_PLAN_RE.match(pname):
                continue
            if pname in existing_plans:
                if overwrite:
                    update_plan(
                        pname,
                        pdata.get("max_domains", 1),
                        pdata.get("max_databases", 1),
                        pdata.get("max_nextjs", 0),
                        pdata.get("max_mongodb", 0),
                        pdata.get("max_docker", 0),
                        cpu_quota_percent=pdata.get("cpu_quota_percent", 100),
                        memory_max_mb=pdata.get("memory_max_mb", 1024),
                        tasks_max=pdata.get("tasks_max", 128),
                        io_weight=pdata.get("io_weight", 100),
                    )
            else:
                add_plan(
                    pname,
                    pdata.get("max_domains", 1),
                    pdata.get("max_databases", 1),
                    pdata.get("max_nextjs", 0),
                    pdata.get("max_mongodb", 0),
                    pdata.get("max_docker", 0),
                    cpu_quota_percent=pdata.get("cpu_quota_percent", 100),
                    memory_max_mb=pdata.get("memory_max_mb", 1024),
                    tasks_max=pdata.get("tasks_max", 128),
                    io_weight=pdata.get("io_weight", 100),
                )

    # 2. Server-wide settings
    iso_settings = manifest.get("isolation_settings") or {}
    if iso_settings and options.get("include_isolation_settings"):
        log("Applying global user isolation settings...", step="Server settings")
        isolation_mgr.save_isolation_settings(
            auto_isolate_new_users=str(iso_settings.get("auto_isolate_new_users", "0")) == "1",
            default_strict_php=str(iso_settings.get("default_strict_php", "0")) == "1",
        )

    dns_settings = manifest.get("dns_settings") or {}
    if dns_settings and options.get("include_dns_settings"):
        log("Restoring global DNS / Nameserver settings...", step="DNS settings")
        conn = dns_mgr._dns_conn()
        try:
            cur = conn.cursor()
            for k, v in dns_settings.items():
                val = _rewrite_ip_in_text(v, old_ip, new_ip) if (old_ip and new_ip) else v
                cur.execute(
                    "INSERT INTO dns_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (k, val),
                )
            conn.commit()
        finally:
            conn.close()

    extras = manifest.get("server_extras") or {}
    if extras.get("backup_config") and options.get("include_backup_config"):
        log("Restoring backup configuration...", step="Backup config")
        backup_mgr.save_backup_settings(extras["backup_config"])

    if extras.get("csf") and options.get("include_csf") and os.path.isdir("/etc/csf"):
        log("Merging CSF Firewall allow/deny/ignore rules...", step="CSF Firewall")
        for fn, content in extras["csf"].items():
            if fn not in ("csf.allow", "csf.deny", "csf.ignore"):
                continue
            dst_f = f"/etc/csf/{fn}"
            existing_set = set()
            if os.path.isfile(dst_f):
                existing_set = {ln.strip() for ln in open(dst_f, errors="replace") if ln.strip()}
            new_lines = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            to_add = [ln for ln in new_lines if ln not in existing_set]
            if to_add:
                with open(dst_f, "a", encoding="utf-8") as f:
                    f.write("\n# Migrated from source server\n" + "\n".join(to_add) + "\n")
        subprocess.run(["csf", "-r"], capture_output=True, text=True)

    # 3. Accounts
    accounts = manifest.get("accounts") or []
    total_accounts = max(len(accounts), 1)
    ssl_src_root = os.path.join(staging_dir, "ssl")

    for idx, acc in enumerate(accounts):
        uname = acc.get("username", "")
        pct = progress_base + int(((idx) / total_accounts) * progress_span)
        if not user_cleanup_mgr.is_valid_target_username(uname):
            msg = f"Skipped invalid/protected username '{uname}'."
            warnings.append(msg)
            results.append({"username": uname, "status": "skipped", "detail": msg})
            continue

        existing_users = get_users()
        if uname in existing_users and not overwrite:
            msg = f"Account '{uname}' already exists on this server (skipped)."
            log(msg, prog=pct, step=f"Skipping {uname}")
            warnings.append(msg)
            results.append({"username": uname, "status": "skipped", "detail": msg})
            continue

        log(f"Migrating account '{uname}' ({idx + 1}/{len(accounts)})...", prog=pct, step=f"Migrating {uname}")
        acc_warnings = []
        try:
            # 3a. Linux user & password
            id_res = subprocess.run(["id", "-u", uname], capture_output=True)
            if id_res.returncode != 0:
                subprocess.run(["useradd", "-m", "-s", "/bin/bash", uname], check=True, capture_output=True, text=True)

            sh_hash = acc.get("shadow_hash") or ""
            if options.get("preserve_passwords", True) and sh_hash.startswith("$") and "\n" not in sh_hash:
                subprocess.run(["usermod", "-p", sh_hash, uname], check=False, capture_output=True, text=True)

            home_dir = user_cleanup_mgr.resolve_safe_user_home(uname)
            os.makedirs(home_dir, exist_ok=True)

            # 3b. Home files
            if options.get("transfer_files", True) and acc.get("has_home", True):
                excludes = ["node_modules", ".next/cache"] if options.get("exclude_node_modules") else []
                if ssh_ctx is not None:
                    log(f"Syncing /home/{uname} files from source server...", step=f"Syncing files: {uname}")
                    ok, sync_msg = ssh_ctx.pull_directory(f"/home/{uname}", home_dir, excludes=excludes)
                    if not ok:
                        raise RuntimeError(f"Home directory sync failed: {sync_msg}")
                else:
                    src_home = os.path.join(staging_dir, "homes", uname)
                    if os.path.isdir(src_home):
                        log(f"Copying /home/{uname} files from migration bundle...", step=f"Copying files: {uname}")
                        shutil.copytree(src_home, home_dir, symlinks=True, dirs_exist_ok=True)
            os.makedirs(os.path.join(home_dir, "public_html"), exist_ok=True)
            _fix_home_ownership(home_dir, uname)

            # 3c. Hosting DB records + ports
            main_dom = (acc.get("main_domain") or "").strip().lower()
            main_type = acc.get("main_domain_type") or "domains"
            if main_type not in VALID_MAIN_DOMAIN_TYPES:
                main_type = "domains"
            plan_name = acc.get("plan") or ""
            resources = acc.get("resources") or {}

            conn = _get_hosting_conn()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO users (username, plan_name, main_domain, main_domain_type)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        plan_name=excluded.plan_name,
                        main_domain=excluded.main_domain,
                        main_domain_type=excluded.main_domain_type
                    """,
                    (uname, plan_name, main_dom, main_type),
                )
                if overwrite:
                    cur.execute("DELETE FROM user_resources WHERE username = ?", (uname,))
                for rtype in ("domains", "databases", "mongodb", "nextjs_apps", "docker_apps"):
                    for rname in resources.get(rtype, []) or []:
                        cur.execute(
                            "SELECT id FROM user_resources WHERE username = ? AND resource_type = ? AND resource_name = ?",
                            (uname, rtype, rname),
                        )
                        if not cur.fetchone():
                            cur.execute(
                                "INSERT INTO user_resources (username, resource_type, resource_name) VALUES (?, ?, ?)",
                                (uname, rtype, rname),
                            )
                conn.commit()
            finally:
                conn.close()

            # Port allocations for Next.js & Docker domains
            port_remaps = {}
            for dom, old_p in (acc.get("nextjs_ports") or {}).items():
                existing_p = get_nextjs_port(dom)
                if existing_p:
                    if str(existing_p) != str(old_p):
                        port_remaps[dom] = (old_p, existing_p)
                else:
                    conn = _get_hosting_conn()
                    try:
                        cur = conn.cursor()
                        taken = cur.execute("SELECT domain FROM nextjs_ports WHERE port = ?", (int(old_p),)).fetchone()
                        if not taken:
                            cur.execute("INSERT INTO nextjs_ports (domain, port) VALUES (?, ?)", (dom, int(old_p)))
                            conn.commit()
                        else:
                            new_p = allocate_nextjs_port(dom)
                            port_remaps[dom] = (old_p, new_p)
                    finally:
                        conn.close()

            for dom, old_p in (acc.get("docker_ports") or {}).items():
                existing_p = get_docker_port(dom)
                if existing_p:
                    if str(existing_p) != str(old_p):
                        port_remaps[dom] = (old_p, existing_p)
                else:
                    conn = _get_hosting_conn()
                    try:
                        cur = conn.cursor()
                        taken = cur.execute("SELECT domain FROM docker_ports WHERE port = ?", (int(old_p),)).fetchone()
                        if not taken:
                            cur.execute("INSERT INTO docker_ports (domain, port) VALUES (?, ?)", (dom, int(old_p)))
                            conn.commit()
                        else:
                            new_p = allocate_docker_port(dom)
                            port_remaps[dom] = (old_p, new_p)
                    finally:
                        conn.close()

            # 3d & 3e. SSL & Web VHosts
            vhosts = acc.get("vhosts") or {}
            for dom, vdict in vhosts.items():
                if not user_cleanup_mgr._is_valid_domain_target(dom):
                    continue
                if options.get("transfer_ssl", True):
                    _restore_ssl_certs_for_domain(dom, ssl_src_root, overwrite=overwrite, log_fn=lambda m: log(m))
                _write_vhosts_for_domain(
                    dom,
                    vdict,
                    port_remap=port_remaps.get(dom),
                    installed_php=installed_php,
                    default_php=default_php,
                    old_ip=old_ip,
                    new_ip=new_ip,
                    overwrite=overwrite,
                    warnings=acc_warnings,
                )

            # 3f. MySQL
            if options.get("transfer_mysql", True):
                _restore_mysql_account_data(staging_dir, acc, overwrite=overwrite, log_fn=lambda m: log(m), warnings=acc_warnings)

            # 3g. MongoDB
            if options.get("transfer_mongodb", True):
                _restore_mongodb_account_data(staging_dir, acc, overwrite=overwrite, log_fn=lambda m: log(m), warnings=acc_warnings)

            # 3h. Pure-FTPd
            iso_meta = acc.get("isolation") or {}
            auto_iso = bool(isolation_mgr.get_isolation_settings().get("auto_isolate_new_users"))
            will_isolate = (bool(iso_meta.get("isolated")) and options.get("preserve_isolation", True)) or auto_iso

            if options.get("transfer_ftp", True):
                try:
                    pw = pwd.getpwnam(uname)
                    ftp_uid = pw.pw_uid if will_isolate else 33
                    ftp_gid = pw.pw_gid if will_isolate else 33
                except KeyError:
                    ftp_uid = ftp_gid = 33
                _restore_pureftpd_entries(uname, acc.get("ftp_entries") or [], ftp_uid, ftp_gid, overwrite=overwrite, warnings=acc_warnings)

            # 3i. DNS Zones
            if options.get("transfer_dns", True):
                for zobj in acc.get("dns_zones") or []:
                    _restore_dns_zone_obj(zobj, old_ip=old_ip, new_ip=new_ip, overwrite=overwrite, warnings=acc_warnings)

            # 3j. CI/CD
            if options.get("transfer_cicd", True):
                _restore_cicd_account_data(staging_dir, uname, acc.get("cicd_repos") or [], overwrite=overwrite)

            # 3k. Isolation & Cron
            if will_isolate:
                log(f"Applying isolated systemd/cgroups runtime for '{uname}'...", step=f"Isolating {uname}")
                iso_ok, iso_msg = isolation_mgr.migrate_user_isolation(
                    uname,
                    strict_php=bool(iso_meta.get("strict_php")),
                )
                if not iso_ok:
                    acc_warnings.append(f"Isolation setup warning: {iso_msg}")

            if options.get("transfer_cron", True):
                existing_crons = {(j.get("schedule"), j.get("command")) for j in cron_mgr.get_cron_jobs(uname) if not j.get("is_comment")}
                for job in acc.get("cron_jobs") or []:
                    sched = (job.get("schedule") or "").strip()
                    cmd = (job.get("command") or "").strip()
                    if sched and cmd and (sched, cmd) not in existing_crons:
                        c_ok, c_msg = cron_mgr.add_cron_job(sched, cmd, username=uname)
                        if not c_ok:
                            acc_warnings.append(f"Cron restore warning ({sched}): {c_msg}")

            warnings.extend(acc_warnings)
            results.append({
                "username": uname,
                "status": "success" if not acc_warnings else "warning",
                "detail": f"Migrated {len(vhosts)} domain(s), {len((acc.get('mysql') or {}).get('dumps', []))} MySQL DB(s)."
                + (f" ({len(acc_warnings)} warning(s))" if acc_warnings else ""),
            })
        except Exception as exc:
            err_msg = f"Failed to migrate '{uname}': {exc}"
            log(err_msg)
            logging.error("%s\n%s", err_msg, traceback.format_exc())
            warnings.append(err_msg)
            results.append({"username": uname, "status": "failed", "detail": str(exc)})

    # 4. Admin standalone domains & root DNS zones
    for adm in manifest.get("admin_domains") or []:
        dom = adm.get("domain", "")
        if not user_cleanup_mgr._is_valid_domain_target(dom):
            continue
        log(f"Migrating standalone domain '{dom}'...", step=f"Admin domain: {dom}")
        if options.get("transfer_files", True) and adm.get("has_var_www"):
            dst_www = f"/var/www/{dom}"
            if ssh_ctx is not None:
                ssh_ctx.pull_directory(dst_www, dst_www)
            else:
                src_www = os.path.join(staging_dir, "var_www", dom)
                if os.path.isdir(src_www):
                    shutil.copytree(src_www, dst_www, symlinks=True, dirs_exist_ok=True)
        if options.get("transfer_ssl", True):
            _restore_ssl_certs_for_domain(dom, ssl_src_root, overwrite=overwrite)
        _write_vhosts_for_domain(
            dom,
            adm.get("vhosts") or {},
            port_remap=None,
            installed_php=installed_php,
            default_php=default_php,
            old_ip=old_ip,
            new_ip=new_ip,
            overwrite=overwrite,
            warnings=warnings,
        )

    for zobj in manifest.get("root_dns_zones") or []:
        _restore_dns_zone_obj(zobj, old_ip=old_ip, new_ip=new_ip, overwrite=overwrite, warnings=warnings)

    # 5. Reload system services safely
    log("Validating and reloading web & DNS services...", prog=96, step="Reloading services")
    if shutil.which("nginx"):
        nt = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
        if nt.returncode == 0:
            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True)
        else:
            warnings.append(f"nginx -t reported issues after migration: {nt.stderr.strip()}")
    if shutil.which("apache2ctl"):
        at = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True)
        if at.returncode == 0:
            subprocess.run(["systemctl", "reload", "apache2"], capture_output=True, text=True)
        else:
            warnings.append(f"apache2ctl configtest reported issues: {at.stderr.strip()}")
    if dns_mgr.is_bind9_installed():
        dns_mgr.rebuild_named_conf_lite()
        dns_mgr.manage_bind9_service("reload")

    return results, warnings


# ---------------------------------------------------------------------------
# Background Job Starters (SSH Migration, Bundle Export, Bundle Import)
# ---------------------------------------------------------------------------

def start_ssh_migration_job(ssh_params, selection, options, reset_host_key=False):
    """Launch background SSH server-to-server transfer job and return (ok, job_id, message)."""
    ok, params, err = validate_ssh_params(
        ssh_params.get("host"),
        ssh_params.get("port", 22),
        ssh_params.get("ssh_user", "root"),
        ssh_params.get("auth_mode", "password"),
        ssh_params.get("password", ""),
        ssh_params.get("private_key", ""),
    )
    if not ok:
        return False, None, err

    users = [u for u in (selection.get("users") or []) if user_cleanup_mgr.is_valid_target_username(u)]
    plans = [p for p in (selection.get("plans") or []) if _SAFE_PLAN_RE.match(p)]
    admin_domains = [d for d in (selection.get("admin_domains") or []) if user_cleanup_mgr._is_valid_domain_target(d)]
    if not users and not plans and not admin_domains and not options.get("include_root_dns") and not options.get("include_dns_settings"):
        return False, None, "Please select at least one account, plan, or server item to migrate."

    _prune_old_jobs()
    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "ssh_transfer",
            "status": "running",
            "progress": 5,
            "current_step": "Connecting to source server",
            "message": "Starting server-to-server migration...",
            "logs": [],
            "results": [],
            "warnings": [],
            "created_at": time.time(),
        }

    def _worker():
        local_staging = tempfile.mkdtemp(prefix="lite_mig_local_")
        remote_staging = f"/tmp/lite_cpanel_mig_{job_id}"
        try:
            _append_log(f"Connecting to {params['ssh_user']}@{params['host']}:{params['port']}...", job_id=job_id)
            with _SSHContext(params, reset_host_key=reset_host_key) as ctx:
                _update_job(job_id, progress=10, current_step="Exporting metadata & databases on source server")
                _append_log("Running exporter on source server...", job_id=job_id)

                export_args = {
                    "staging_dir": remote_staging,
                    "users": users,
                    "plans": plans,
                    "admin_domains": admin_domains,
                    "options": options,
                }
                exp_res = ctx.run_remote_python(_REMOTE_EXPORT_SCRIPT, args_dict=export_args, timeout=3600)
                if exp_res.returncode != 0 or "EXPORT_OK" not in exp_res.stdout:
                    err_txt = (exp_res.stderr or exp_res.stdout or "Remote export failed").strip()
                    raise RuntimeError(f"Source export failed: {err_txt}")

                _update_job(job_id, progress=20, current_step="Downloading metadata & database dumps")
                _append_log("Pulling exported metadata and database dumps via SSH...", job_id=job_id)
                ctx.pull_tar_stream(remote_staging, local_staging, timeout=3600)

                manifest_path = os.path.join(local_staging, "manifest.json")
                with open(manifest_path, "r", encoding="utf-8") as f:
                    manifest = json.load(f)

                results, warnings = _apply_staging_to_local(
                    local_staging,
                    manifest,
                    options,
                    ssh_ctx=ctx,
                    job_id=job_id,
                    progress_base=25,
                    progress_span=70,
                )

                _append_log("Cleaning up temporary staging directory on source server...", job_id=job_id)
                ctx.run_ssh(f"rm -rf {shlex.quote(remote_staging)}", timeout=60)

                has_fail = any(r.get("status") == "failed" for r in results)
                summary = f"Migration finished: {len(results)} account(s) processed, {len(warnings)} warning(s)."
                _append_log(summary, job_id=job_id)
                _update_job(
                    job_id,
                    status="completed",
                    progress=100,
                    current_step="Completed",
                    message=summary + (" Review failed items in summary." if has_fail else ""),
                    results=results,
                    warnings=warnings,
                )
        except Exception as exc:
            err_msg = f"Migration failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(
                job_id,
                status="failed",
                progress=100,
                current_step="Failed",
                message=err_msg,
            )
        finally:
            shutil.rmtree(local_staging, ignore_errors=True)

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Migration started."


def list_migration_bundles():
    """Return list of .tar.gz migration bundles in /backup/migrations."""
    _ensure_migration_dirs()
    bundles = []
    for fn in sorted(os.listdir(MIGRATION_BUNDLES_DIR), reverse=True):
        if not _SAFE_BUNDLE_RE.match(fn):
            continue
        fp = os.path.join(MIGRATION_BUNDLES_DIR, fn)
        if not os.path.isfile(fp):
            continue
        st = os.stat(fp)
        bundles.append({
            "filename": fn,
            "size_mb": round(st.st_size / (1024 * 1024), 2),
            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
        })
    return bundles


def resolve_bundle_path(filename):
    """Return validated absolute path inside MIGRATION_BUNDLES_DIR or None."""
    _ensure_migration_dirs()
    fn = os.path.basename((filename or "").strip())
    if not fn or not _SAFE_BUNDLE_RE.match(fn):
        return None
    full = os.path.abspath(os.path.join(MIGRATION_BUNDLES_DIR, fn))
    if os.path.commonpath([os.path.abspath(MIGRATION_BUNDLES_DIR), full]) != os.path.abspath(MIGRATION_BUNDLES_DIR):
        return None
    return full


def delete_migration_bundle(filename):
    path = resolve_bundle_path(filename)
    if not path or not os.path.isfile(path):
        return False, "Migration bundle not found."
    try:
        os.remove(path)
        return True, f"Deleted bundle '{os.path.basename(path)}'."
    except OSError as exc:
        return False, f"Failed to delete bundle: {exc}"


def inspect_bundle_manifest(bundle_path):
    """Extract and return manifest.json from a migration .tar.gz bundle without full extraction."""
    if not bundle_path or not os.path.isfile(bundle_path):
        return False, None, "Bundle file not found."
    try:
        with tarfile.open(bundle_path, "r:*") as tf:
            member = None
            for m in tf.getmembers():
                norm = m.name.lstrip("./")
                if norm == "manifest.json":
                    member = m
                    break
            if not member:
                return False, None, "Invalid migration archive: manifest.json missing."
            f = tf.extractfile(member)
            manifest = json.load(f)
        local_inv = get_local_inventory()
        acc_summary = []
        for acc in manifest.get("accounts") or []:
            uname = acc.get("username", "")
            res = acc.get("resources") or {}
            acc_summary.append({
                "username": uname,
                "plan": acc.get("plan", ""),
                "main_domain": acc.get("main_domain", ""),
                "domains_count": len(acc.get("vhosts") or {}),
                "mysql_count": len(res.get("databases") or []),
                "mongodb_count": len(res.get("mongodb") or []),
                "exists_locally": uname in local_inv["users"],
            })
        return True, {
            "source_hostname": manifest.get("source_hostname", ""),
            "source_ip": manifest.get("source_ip", ""),
            "exported_at": manifest.get("exported_at", ""),
            "plans": list((manifest.get("plans") or {}).keys()),
            "accounts": acc_summary,
            "admin_domains": [d.get("domain") for d in manifest.get("admin_domains") or []],
            "root_dns_zones": [z.get("domain") for z in manifest.get("root_dns_zones") or []],
            "local_ip": local_inv["ip"],
        }, "Bundle inspected."
    except Exception as exc:
        return False, None, f"Unable to inspect bundle: {exc}"


def start_bundle_export_job(selection, options):
    """Export selected local accounts & settings into a portable .tar.gz bundle."""
    _ensure_migration_dirs()
    _prune_old_jobs()
    users = [u for u in (selection.get("users") or []) if user_cleanup_mgr.is_valid_target_username(u)]
    plans = [p for p in (selection.get("plans") or []) if _SAFE_PLAN_RE.match(p)]
    admin_domains = [d for d in (selection.get("admin_domains") or []) if user_cleanup_mgr._is_valid_domain_target(d)]
    if not users and not plans and not admin_domains and not options.get("include_root_dns"):
        return False, None, "Select at least one account, plan, or item to export."

    job_id = uuid.uuid4().hex[:12]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    bundle_name = f"lite-cpanel-migration-{ts}.tar.gz"
    bundle_path = os.path.join(MIGRATION_BUNDLES_DIR, bundle_name)

    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "bundle_export",
            "status": "running",
            "progress": 5,
            "current_step": "Preparing export",
            "message": f"Building migration bundle {bundle_name}...",
            "logs": [],
            "results": [],
            "warnings": [],
            "bundle_filename": bundle_name,
            "created_at": time.time(),
        }

    def _worker():
        staging_dir = tempfile.mkdtemp(prefix="lite_mig_exp_")
        try:
            _append_log(f"Starting migration bundle export: {bundle_name}", job_id=job_id)
            manifest = _run_local_export(
                staging_dir,
                users,
                plans,
                admin_domains,
                options,
                log_fn=lambda m: _append_log(m, job_id=job_id),
            )
            _update_job(job_id, progress=75, current_step="Compressing archive")
            _append_log(f"Compressing bundle to {bundle_path}...", job_id=job_id)
            with tarfile.open(bundle_path, "w:gz") as tf:
                tf.add(staging_dir, arcname=".")
            os.chmod(bundle_path, 0o600)
            size_mb = round(os.path.getsize(bundle_path) / (1024 * 1024), 2)
            msg = f"Export complete: {bundle_name} ({size_mb} MB)."
            _append_log(msg, job_id=job_id)
            _update_job(
                job_id,
                status="completed",
                progress=100,
                current_step="Completed",
                message=msg,
                warnings=manifest.get("warnings", []),
            )
        except Exception as exc:
            if os.path.exists(bundle_path):
                os.remove(bundle_path)
            err_msg = f"Bundle export failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(job_id, status="failed", progress=100, current_step="Failed", message=err_msg)
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Bundle export started."


def start_bundle_import_job(bundle_path, options, cleanup_source=False):
    """Import a .tar.gz migration bundle in the background."""
    if not bundle_path or not os.path.isfile(bundle_path):
        return False, None, "Migration bundle file not found."

    _prune_old_jobs()
    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "bundle_import",
            "status": "running",
            "progress": 5,
            "current_step": "Extracting migration archive",
            "message": "Extracting migration bundle...",
            "logs": [],
            "results": [],
            "warnings": [],
            "created_at": time.time(),
        }

    def _worker():
        staging_dir = tempfile.mkdtemp(prefix="lite_mig_imp_")
        try:
            _append_log(f"Extracting migration bundle {os.path.basename(bundle_path)}...", job_id=job_id)
            _safe_extract_tar(bundle_path, staging_dir, preserve_symlinks=True)
            manifest_path = os.path.join(staging_dir, "manifest.json")
            if not os.path.isfile(manifest_path):
                raise ValueError("Invalid migration bundle: manifest.json missing.")
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

            results, warnings = _apply_staging_to_local(
                staging_dir,
                manifest,
                options,
                ssh_ctx=None,
                job_id=job_id,
                progress_base=20,
                progress_span=76,
            )
            summary = f"Bundle import complete: {len(results)} account(s) processed, {len(warnings)} warning(s)."
            _append_log(summary, job_id=job_id)
            _update_job(
                job_id,
                status="completed",
                progress=100,
                current_step="Completed",
                message=summary,
                results=results,
                warnings=warnings,
            )
        except Exception as exc:
            err_msg = f"Bundle import failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(job_id, status="failed", progress=100, current_step="Failed", message=err_msg)
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)
            if cleanup_source and os.path.isfile(bundle_path):
                try:
                    os.remove(bundle_path)
                except OSError:
                    pass

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Bundle import started."
