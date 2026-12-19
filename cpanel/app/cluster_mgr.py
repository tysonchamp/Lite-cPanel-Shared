import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import uuid

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_DB_FILENAME = "cluster.db"
_KEY_FILENAME = ".cluster_fernet.key"
_LOCK = threading.Lock()

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
_SAFE_USER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")

ALLOWED_REMOTE_ACTIONS = {
    "restart_cpanel": "systemctl restart cpanel",
    "restart_nginx": "systemctl restart nginx",
    "restart_apache2": "systemctl restart apache2",
    "restart_mariadb": "systemctl restart mariadb",
    "restart_isolated_php": "for s in /etc/systemd/system/lite-php-fpm-*.service; do [ -f \"$s\" ] && systemctl restart \"$(basename \"$s\")\"; done; true",
    "apt_update": "DEBIAN_FRONTEND=noninteractive apt-get update -qq",
}


def _get_data_dir():
    d = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(d, exist_ok=True)
    return d


def _get_db_path():
    return os.path.join(_get_data_dir(), _DB_FILENAME)


def _get_fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    key_path = os.path.join(_get_data_dir(), _KEY_FILENAME)
    if os.path.isfile(key_path):
        with open(key_path, "rb") as f:
            key = f.read().strip()
    else:
        key = Fernet.generate_key()
        with open(key_path, "wb") as f:
            f.write(key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    return Fernet(key)


def _encrypt_secret(plaintext):
    if not plaintext:
        return ""
    f = _get_fernet()
    if f is None:
        raise RuntimeError("cryptography package is required to store SSH passwords securely. Use SSH key auth instead.")
    return f.encrypt(plaintext.encode("utf-8")).decode("ascii")


def _decrypt_secret(token):
    if not token:
        return ""
    f = _get_fernet()
    if f is None:
        return ""
    try:
        return f.decrypt(token.encode("ascii")).decode("utf-8")
    except Exception:
        return ""


def _db_conn():
    path = _get_db_path()
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cluster_nodes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            ssh_port INTEGER NOT NULL DEFAULT 22,
            ssh_user TEXT NOT NULL DEFAULT 'root',
            panel_port INTEGER NOT NULL DEFAULT 2083,
            auth_type TEXT NOT NULL DEFAULT 'migration_key',
            encrypted_secret TEXT,
            tags TEXT,
            last_status TEXT NOT NULL DEFAULT 'unknown',
            last_error TEXT,
            last_metrics_json TEXT,
            last_checked REAL DEFAULT 0,
            created_at REAL NOT NULL
        )
        """
    )
    conn.commit()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def get_migration_pubkey_info():
    try:
        import migration_mgr
        return migration_mgr.MIGRATION_KEY_PATH, migration_mgr.MIGRATION_PUBKEY_PATH
    except Exception:
        base = os.path.join(_get_data_dir(), "migration")
        return os.path.join(base, "id_ed25519"), os.path.join(base, "id_ed25519.pub")


def list_nodes():
    with _LOCK:
        conn = _db_conn()
        try:
            rows = conn.execute("SELECT * FROM cluster_nodes ORDER BY created_at ASC").fetchall()
        finally:
            conn.close()
    nodes = []
    for r in rows:
        d = dict(r)
        d.pop("encrypted_secret", None)
        try:
            d["metrics"] = json.loads(d.get("last_metrics_json") or "{}")
        except (ValueError, TypeError):
            d["metrics"] = {}
        nodes.append(d)
    return nodes


def add_node(name, host, ssh_port=22, ssh_user="root", panel_port=2083, auth_type="migration_key", secret="", tags=""):
    clean_name = str(name or "").strip()[:80]
    clean_host = str(host or "").strip()
    clean_user = str(ssh_user or "root").strip()
    if not clean_name:
        return False, "Node name is required."
    if not _SAFE_HOST_RE.match(clean_host) or clean_host.startswith("-"):
        return False, "Invalid hostname or IP address."
    if not _SAFE_USER_RE.match(clean_user):
        return False, "Invalid SSH username."
    try:
        s_port = int(ssh_port)
        p_port = int(panel_port)
        if not (1 <= s_port <= 65535) or not (1 <= p_port <= 65535):
            raise ValueError()
    except (TypeError, ValueError):
        return False, "SSH and Panel ports must be between 1 and 65535."

    auth = str(auth_type or "migration_key").strip().lower()
    if auth not in ("migration_key", "custom_key", "password"):
        return False, "Invalid SSH authentication type."
    if auth in ("custom_key", "password") and not secret:
        return False, "SSH password or custom private key is required for the chosen auth type."

    try:
        enc_secret = _encrypt_secret(secret) if secret else ""
    except RuntimeError as e:
        return False, str(e)

    node_id = uuid.uuid4().hex[:12]
    with _LOCK:
        conn = _db_conn()
        try:
            conn.execute(
                """
                INSERT INTO cluster_nodes (
                    id, name, host, ssh_port, ssh_user, panel_port,
                    auth_type, encrypted_secret, tags, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (node_id, clean_name, clean_host, s_port, clean_user, p_port, auth, enc_secret, str(tags or "").strip()[:120], time.time()),
            )
            conn.commit()
        finally:
            conn.close()
    return True, f"Node '{clean_name}' ({clean_host}) added to cluster."


def delete_node(node_id):
    with _LOCK:
        conn = _db_conn()
        try:
            cur = conn.execute("DELETE FROM cluster_nodes WHERE id = ?", (str(node_id or "").strip(),))
            conn.commit()
            return (cur.rowcount > 0), ("Node removed from cluster." if cur.rowcount else "Node not found.")
        finally:
            conn.close()


def _get_node_raw(node_id):
    with _LOCK:
        conn = _db_conn()
        try:
            row = conn.execute("SELECT * FROM cluster_nodes WHERE id = ?", (str(node_id or "").strip(),)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def _run_ssh_command(node, remote_cmd, timeout=20):
    if not shutil.which("ssh"):
        return False, "", "OpenSSH client (`ssh`) is not installed."
    host = node["host"]
    user = node["ssh_user"]
    port = int(node["ssh_port"])
    auth = node["auth_type"]
    secret = _decrypt_secret(node.get("encrypted_secret") or "")

    if not _SAFE_HOST_RE.match(host) or host.startswith("-") or not _SAFE_USER_RE.match(user):
        return False, "", "Node host or user failed validation."

    known_hosts = os.path.join(_get_data_dir(), "cluster_known_hosts")
    ssh_opts = [
        "-p", str(port),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "ConnectTimeout=8",
        "-o", "LogLevel=ERROR",
    ]

    tmp_files = []
    env = os.environ.copy()
    try:
        if auth == "migration_key":
            key_path, _ = get_migration_pubkey_info()
            if not os.path.isfile(key_path):
                return False, "", "Server Ed25519 migration key has not been generated yet (open Server Migration first)."
            ssh_opts.extend(["-i", key_path, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"])
        elif auth == "custom_key":
            if not secret:
                return False, "", "Stored custom SSH private key is missing."
            kf = tempfile.NamedTemporaryFile(mode="w", prefix="lite_cls_key_", delete=False)
            kf.write(secret.strip() + "\n")
            kf.close()
            os.chmod(kf.name, 0o600)
            tmp_files.append(kf.name)
            ssh_opts.extend(["-i", kf.name, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"])
        elif auth == "password":
            if not secret:
                return False, "", "Stored SSH password is missing."
            askpass = tempfile.NamedTemporaryFile(mode="w", prefix="lite_cls_ask_", delete=False)
            askpass.write("#!/bin/sh\nprintf '%s\\n' \"$LITE_CLS_PW\"\n")
            askpass.close()
            os.chmod(askpass.name, stat.S_IRUSR | stat.S_IXUSR)
            tmp_files.append(askpass.name)
            env["SSH_ASKPASS"] = askpass.name
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = ":0"
            env["LITE_CLS_PW"] = secret
            ssh_opts.extend(["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive"])

        cmd = ["ssh"] + ssh_opts + [f"{user}@{host}", remote_cmd]
        res = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env, timeout=timeout)
        return (res.returncode == 0), (res.stdout or ""), (res.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return False, "", f"SSH connection timed out after {timeout}s."
    except Exception as e:
        return False, "", str(e)
    finally:
        for p in tmp_files:
            try:
                os.remove(p)
            except OSError:
                pass


_REMOTE_PROBE_PY = (
    "python3 -c \""
    "import json, os, platform, shutil, sqlite3, subprocess; "
    "out = {'os': platform.system() + ' ' + platform.release(), 'kernel': platform.release(), 'uptime': '', 'load': [round(x,2) for x in os.getloadavg()]}; "
    "p = '/etc/os-release'; "
    "lines = open(p).read().splitlines() if os.path.isfile(p) else []; "
    "osn = [l.split('=',1)[1].strip(' \\\"') for l in lines if l.startswith('PRETTY_NAME=')]; "
    "out['os'] = osn[0] if osn else out['os']; "
    "mi = {l.split(':')[0]: int(l.split()[1]) for l in open('/proc/meminfo') if ':' in l and l.split()[1].isdigit()} if os.path.isfile('/proc/meminfo') else {}; "
    "mt = mi.get('MemTotal', 0); ma = mi.get('MemAvailable', mi.get('MemFree', 0)); "
    "out['ram_total_gb'] = round(mt/1048576.0, 2); out['ram_used_gb'] = round((mt-ma)/1048576.0, 2); out['ram_pct'] = round(((mt-ma)/mt)*100, 1) if mt else 0; "
    "du = shutil.disk_usage('/'); "
    "out['disk_total_gb'] = round(du.total/(1024**3), 1); out['disk_used_gb'] = round(du.used/(1024**3), 1); out['disk_pct'] = round((du.used/du.total)*100, 1) if du.total else 0; "
    "up = float(open('/proc/uptime').read().split()[0]) if os.path.isfile('/proc/uptime') else 0; "
    "out['uptime'] = f'{int(up//86400)}d {int((up%86400)//3600)}h {int((up%3600)//60)}m'; "
    "out['reboot_required'] = os.path.exists('/var/run/reboot-required'); "
    "svcs = {}; "
    "[svcs.update({s: subprocess.run(['systemctl','is-active',s], capture_output=True, text=True).stdout.strip()}) for s in ('cpanel','nginx','apache2','mariadb')]; "
    "out['services'] = svcs; "
    "dbp = '/var/lib/lite-cpanel/hosting.db'; users = 0; domains = 0; "
    "con = sqlite3.connect(dbp) if os.path.isfile(dbp) else None; "
    "users = con.execute('SELECT COUNT(*) FROM users').fetchone()[0] if con else 0; "
    "domains = con.execute('SELECT COUNT(*) FROM domains').fetchone()[0] if con else 0; "
    "con and con.close(); "
    "out['users'] = users; out['domains'] = domains; "
    "uc = '/var/lib/lite-cpanel/os_updates_cache.json'; "
    "out['pending_updates'] = json.load(open(uc)).get('counts', {}).get('total', 0) if os.path.isfile(uc) else 0; "
    "print(json.dumps(out))\""
)


def check_node_health(node_id):
    node = _get_node_raw(node_id)
    if not node:
        return False, "Node not found.", {}

    ok, stdout, stderr = _run_ssh_command(node, _REMOTE_PROBE_PY, timeout=20)
    now = time.time()
    metrics = {}
    status = "offline"
    err_msg = stderr or "Remote probe failed."

    if ok and stdout.strip():
        try:
            metrics = json.loads(stdout.strip().splitlines()[-1])
            status = "online"
            err_msg = ""
        except ValueError:
            err_msg = "Invalid JSON response from remote node."

    with _LOCK:
        conn = _db_conn()
        try:
            conn.execute(
                "UPDATE cluster_nodes SET last_status=?, last_error=?, last_metrics_json=?, last_checked=? WHERE id=?",
                (status, err_msg[:300], json.dumps(metrics), now, node_id),
            )
            conn.commit()
        finally:
            conn.close()
    return (status == "online"), ("" if status == "online" else err_msg), metrics


def run_node_action(node_id, action):
    if action not in ALLOWED_REMOTE_ACTIONS:
        return False, "Action is not allowed."
    node = _get_node_raw(node_id)
    if not node:
        return False, "Node not found."
    cmd = ALLOWED_REMOTE_ACTIONS[action]
    ok, stdout, stderr = _run_ssh_command(node, cmd, timeout=45)
    if ok:
        if action in ("restart_cpanel", "restart_nginx", "restart_apache2", "restart_mariadb", "restart_isolated_php"):
            check_node_health(node_id)
        return True, f"Action '{action}' completed on {node['name']}."
    return False, f"Action failed on {node['name']}: {stderr or stdout}"


def get_local_node_metrics():
    """Return local panel host telemetry in the same shape as remote cluster nodes."""
    import platform
    metrics = {
        "os": f"{platform.system()} {platform.release()}",
        "kernel": platform.release(),
        "uptime": "—",
        "load": [round(x, 2) for x in os.getloadavg()],
        "ram_total_gb": 0,
        "ram_used_gb": 0,
        "ram_pct": 0,
        "disk_total_gb": 0,
        "disk_used_gb": 0,
        "disk_pct": 0,
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "services": {},
        "users": 0,
        "domains": 0,
        "pending_updates": 0,
    }
    try:
        import os_updates_mgr
        metrics["os"] = os_updates_mgr.get_os_info().get("pretty_name", metrics["os"])
        metrics["pending_updates"] = os_updates_mgr.get_os_updates_summary(refresh=False).get("total_count", 0)
    except Exception:
        pass
    try:
        import psutil
        mem = psutil.virtual_memory()
        du = psutil.disk_usage("/")
        up = max(0, time.time() - psutil.boot_time())
        metrics["ram_total_gb"] = round(mem.total / (1024 ** 3), 2)
        metrics["ram_used_gb"] = round(mem.used / (1024 ** 3), 2)
        metrics["ram_pct"] = mem.percent
        metrics["disk_total_gb"] = round(du.total / (1024 ** 3), 1)
        metrics["disk_used_gb"] = round(du.used / (1024 ** 3), 1)
        metrics["disk_pct"] = du.percent
        metrics["uptime"] = f"{int(up // 86400)}d {int((up % 86400) // 3600)}h {int((up % 3600) // 60)}m"
    except Exception:
        pass
    if shutil.which("systemctl"):
        for s in ("cpanel", "nginx", "apache2", "mariadb"):
            try:
                metrics["services"][s] = subprocess.run(
                    ["systemctl", "is-active", s], capture_output=True, text=True, timeout=3
                ).stdout.strip()
            except Exception:
                metrics["services"][s] = "unknown"
    try:
        from hosting_mgr import get_users
        from domains_mgr import get_virtual_hosts
        metrics["users"] = len(get_users() or {})
        metrics["domains"] = len(get_virtual_hosts("admin") or [])
    except Exception:
        pass
    return metrics

