import json
import os
import pwd
import re
import shutil
import subprocess

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_QUOTAS_FILENAME = "quotas.json"
_SAFE_USER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")


def _get_quotas_path():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, _QUOTAS_FILENAME)


def load_quota_limits():
    path = _get_quotas_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _save_quota_limits(data):
    path = _get_quotas_path()
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def get_home_mount_info():
    """Detect mount point, device, filesystem type, and kernel quota flags for /home."""
    target = "/home" if os.path.exists("/home") else "/"
    mount_point = "/"
    device = ""
    fs_type = ""
    options = []

    if os.path.isfile("/proc/mounts"):
        try:
            best_len = -1
            with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    dev, mp, fst, opts = parts[0], parts[1], parts[2], parts[3]
                    if target == mp or target.startswith(mp.rstrip("/") + "/") or mp == "/":
                        if len(mp) > best_len:
                            best_len = len(mp)
                            device, mount_point, fs_type = dev, mp, fst
                            options = [o.strip() for o in opts.split(",") if o.strip()]
        except OSError:
            pass

    usrquota_active = any(
        o in ("usrquota", "uquota", "usrjquota=aquota.user", "quota") or o.startswith("usrjquota=")
        for o in options
    )
    prjquota_active = any(o in ("prjquota", "pquota") for o in options)
    has_setquota = bool(shutil.which("setquota"))
    has_xfs_quota = bool(shutil.which("xfs_quota"))
    enforced = (
        (fs_type.startswith("ext") and usrquota_active and has_setquota)
        or (fs_type == "xfs" and (usrquota_active or prjquota_active) and has_xfs_quota)
    )

    if fs_type == "xfs":
        enable_hint = f"Add `uquota,pquota` to mount options for `{mount_point}` in `/etc/fstab` and reboot (or remount)."
    else:
        enable_hint = f"Install `quota`, add `usrjquota=aquota.user,jqfmt=vfsv0` to `{mount_point}` in `/etc/fstab`, then run `mount -o remount {mount_point} && quotacheck -cum {mount_point} && quotaon -v {mount_point}`."

    return {
        "mount_point": mount_point,
        "device": device,
        "fs_type": fs_type or "unknown",
        "options": options,
        "usrquota_active": usrquota_active,
        "prjquota_active": prjquota_active,
        "has_setquota": has_setquota,
        "has_xfs_quota": has_xfs_quota,
        "kernel_enforced": enforced,
        "enable_hint": enable_hint,
    }


def get_dir_inode_count(path):
    """Return number of inodes (files + dirs + symlinks) inside `path`."""
    if not path or not os.path.isdir(path):
        return 0
    try:
        res = subprocess.run(
            ["du", "--inodes", "-s", path],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return int(res.stdout.strip().split()[0])
    except Exception:
        pass
    # Fallback Python scan (capped to avoid long stalls)
    count = 1
    stack = [path]
    while stack and count < 500000:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    count += 1
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass
    return count


def get_dir_bytes(path):
    if not path or not os.path.isdir(path):
        return 0
    try:
        res = subprocess.run(
            ["du", "-sb", path],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return int(res.stdout.strip().split()[0])
    except Exception:
        pass
    return 0


def _apply_kernel_quota(username, disk_soft_mb, disk_hard_mb, inode_soft, inode_hard):
    """Apply hard/soft quota via setquota (ext4) or xfs_quota (XFS) when kernel quotas are active."""
    mi = get_home_mount_info()
    if not mi["kernel_enforced"]:
        return False, "Kernel quotas not active on mount; saved as tracked/advisory limit."

    try:
        pwd.getpwnam(username)
    except KeyError:
        return False, f"Linux user '{username}' does not exist."

    mp = mi["mount_point"]
    if mi["fs_type"] == "xfs" and mi["has_xfs_quota"]:
        bsoft = f"{int(disk_soft_mb)}m" if disk_soft_mb > 0 else "0"
        bhard = f"{int(disk_hard_mb)}m" if disk_hard_mb > 0 else "0"
        cmd = [
            "xfs_quota", "-x", "-c",
            f"limit -u bsoft={bsoft} bhard={bhard} isoft={int(inode_soft)} ihard={int(inode_hard)} {username}",
            mp,
        ]
    elif mi["has_setquota"]:
        soft_kb = int(disk_soft_mb) * 1024
        hard_kb = int(disk_hard_mb) * 1024
        cmd = [
            "setquota", "-u", username,
            str(soft_kb), str(hard_kb),
            str(int(inode_soft)), str(int(inode_hard)),
            mp,
        ]
    else:
        return False, "No quota enforcement tool found (setquota / xfs_quota)."

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=10)
        if res.returncode == 0:
            return True, f"Kernel quota enforced on {mp} for '{username}'."
        return False, f"Quota command failed: {(res.stderr or res.stdout).strip()}"
    except Exception as e:
        return False, f"Failed to apply kernel quota: {str(e)}"


def set_user_quota(username, disk_soft_mb=0, disk_hard_mb=0, inode_soft=0, inode_hard=0):
    uname = str(username or "").strip()
    if not _SAFE_USER_RE.match(uname):
        return False, "Invalid username."
    try:
        ds = max(0, int(disk_soft_mb or 0))
        dh = max(0, int(disk_hard_mb or 0))
        ino_s = max(0, int(inode_soft or 0))
        ino_h = max(0, int(inode_hard or 0))
    except (TypeError, ValueError):
        return False, "Quota values must be whole numbers (0 = unlimited)."

    if dh > 0 and ds > dh:
        return False, "Soft disk limit cannot exceed hard disk limit."
    if ino_h > 0 and ino_s > ino_h:
        return False, "Soft inode limit cannot exceed hard inode limit."

    all_q = load_quota_limits()
    if ds == 0 and dh == 0 and ino_s == 0 and ino_h == 0:
        all_q.pop(uname, None)
    else:
        all_q[uname] = {
            "disk_soft_mb": ds,
            "disk_hard_mb": dh,
            "inode_soft": ino_s,
            "inode_hard": ino_h,
        }
    _save_quota_limits(all_q)

    enforced, note = _apply_kernel_quota(uname, ds, dh, ino_s, ino_h)
    prefix = "Quota updated and enforced in kernel" if enforced else "Quota saved"
    return True, f"{prefix} for '{uname}'. {note}" if note else f"{prefix} for '{uname}'."


def get_user_quota_record(username):
    all_q = load_quota_limits()
    rec = all_q.get(username) or {}
    return {
        "disk_soft_mb": int(rec.get("disk_soft_mb") or 0),
        "disk_hard_mb": int(rec.get("disk_hard_mb") or 0),
        "inode_soft": int(rec.get("inode_soft") or 0),
        "inode_hard": int(rec.get("inode_hard") or 0),
    }


def _format_bytes(b):
    val = float(b or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or u == "TB":
            return f"{int(val)} B" if u == "B" else (f"{val:.2f} {u}" if u in ("GB", "TB") else f"{val:.1f} {u}")
        val /= 1024.0
    return "0 B"


def get_all_users_quota_report():
    """Return filesystem mount info plus per-user disk + inode usage vs configured quotas."""
    mount_info = get_home_mount_info()
    limits = load_quota_limits()
    rows = []
    total_bytes = 0
    total_inodes = 0
    over_quota = 0

    try:
        from hosting_mgr import get_users
        users = get_users() or {}
    except Exception:
        users = {}

    for uname, udata in sorted(users.items()):
        home_dir = f"/home/{uname}"
        used_b = get_dir_bytes(home_dir)
        used_mb = round(used_b / (1024 * 1024), 1)
        inodes_used = get_dir_inode_count(home_dir)
        q = limits.get(uname) or {}
        ds = int(q.get("disk_soft_mb") or 0)
        dh = int(q.get("disk_hard_mb") or 0)
        ino_s = int(q.get("inode_soft") or 0)
        ino_h = int(q.get("inode_hard") or 0)

        disk_pct = round((used_mb / dh) * 100.0, 1) if dh > 0 else 0
        inode_pct = round((inodes_used / ino_h) * 100.0, 1) if ino_h > 0 else 0

        status = "ok"
        if (dh > 0 and used_mb >= dh) or (ino_h > 0 and inodes_used >= ino_h):
            status = "over"
            over_quota += 1
        elif (ds > 0 and used_mb >= ds) or (ino_s > 0 and inodes_used >= ino_s):
            status = "warn"

        total_bytes += used_b
        total_inodes += inodes_used
        rows.append({
            "username": uname,
            "plan": udata.get("plan") or "Standard",
            "main_domain": udata.get("main_domain") or "",
            "home_dir": home_dir,
            "used_bytes": used_b,
            "used_mb": used_mb,
            "used_human": _format_bytes(used_b),
            "inodes_used": inodes_used,
            "disk_soft_mb": ds,
            "disk_hard_mb": dh,
            "inode_soft": ino_s,
            "inode_hard": ino_h,
            "disk_pct": min(100.0, disk_pct) if dh > 0 else 0,
            "inode_pct": min(100.0, inode_pct) if ino_h > 0 else 0,
            "status": status,
        })

    rows.sort(key=lambda r: r["used_bytes"], reverse=True)
    return {
        "mount": mount_info,
        "users": rows,
        "summary": {
            "total_users": len(rows),
            "total_disk_human": _format_bytes(total_bytes),
            "total_inodes": total_inodes,
            "over_quota": over_quota,
        },
    }

