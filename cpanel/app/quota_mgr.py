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
    enforced = False
    if fs_type.startswith("ext") and usrquota_active and has_setquota:
        if shutil.which("quotaon") and os.geteuid() == 0:
            try:
                p = subprocess.run(
                    ["quotaon", "-pu", mount_point],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=5,
                )
                out = (p.stdout or p.stderr or "").lower()
                enforced = ("is on" in out) or (p.returncode == 0 and "is off" not in out)
            except Exception:
                enforced = False
        else:
            enforced = True
    elif fs_type == "xfs" and (usrquota_active or prjquota_active) and has_xfs_quota:
        enforced = True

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


def _update_fstab_quota_options(mount_point, fs_type, fstab_path="/etc/fstab", backup_dir=None):
    """
    Safely add quota mount options for `mount_point` in `/etc/fstab` with backup and rollback.
    Returns (changed: bool, ok: bool, message: str, backup_path: str | None).
    """
    import time

    if not os.path.isfile(fstab_path):
        return False, False, f"{fstab_path} not found.", None

    with open(fstab_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    new_lines = []
    found = False
    changed = False

    is_xfs = (fs_type == "xfs")
    target_opts = ["uquota", "pquota"] if is_xfs else ["usrjquota=aquota.user", "jqfmt=vfsv0"]

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(raw)
            continue
        parts = stripped.split()
        if len(parts) >= 4 and parts[1] == mount_point:
            found = True
            opts = [o.strip() for o in parts[3].split(",") if o.strip()]
            has_already = (
                any(o in ("uquota", "usrquota") for o in opts)
                if is_xfs
                else any(o in ("usrquota", "usrjquota=aquota.user", "quota") or o.startswith("usrjquota=") for o in opts)
            )
            if has_already:
                new_lines.append(raw)
                continue
            for to in target_opts:
                if to not in opts:
                    opts.append(to)
            parts[3] = ",".join(opts)
            # Pad remaining fields cleanly (dump & pass default 0 0 if missing)
            while len(parts) < 6:
                parts.append("0")
            new_lines.append("\t".join(parts) + "\n")
            changed = True
        else:
            new_lines.append(raw)

    if not found:
        return False, False, f"No entry matching mount point '{mount_point}' found in {fstab_path}.", None
    if not changed:
        return False, True, f"Quota options are already present for '{mount_point}' in {fstab_path}.", None

    bdir = backup_dir or (_PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR)
    os.makedirs(bdir, exist_ok=True)
    backup_path = os.path.join(bdir, f"fstab.backup.{int(time.time())}")
    shutil.copy2(fstab_path, backup_path)

    tmp_path = f"{fstab_path}.litecpanel.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.writelines(new_lines)
    os.replace(tmp_path, fstab_path)

    # Validate /etc/fstab syntax immediately if findmnt is available; rollback on error
    if shutil.which("findmnt"):
        chk = subprocess.run(
            ["findmnt", "--verify", "--tab-file", fstab_path],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
        if chk.returncode != 0:
            shutil.copy2(backup_path, fstab_path)
            err = (chk.stderr or chk.stdout or "findmnt validation failed").strip()
            return False, False, f"Rolled back {fstab_path} after validation error: {err}", backup_path

    return True, True, f"Updated {fstab_path} for '{mount_point}' (backup: {backup_path}).", backup_path


def apply_all_saved_quotas():
    """Apply all saved user quota limits from quotas.json to the kernel."""
    mi = get_home_mount_info()
    if not mi["kernel_enforced"]:
        return False, "Kernel quotas are not active yet on this mount."
    limits = load_quota_limits()
    if not limits:
        return True, "No per-user quota limits configured to sync."
    ok_cnt = 0
    errors = []
    for uname, rec in sorted(limits.items()):
        ok, msg = _apply_kernel_quota(
            uname,
            int(rec.get("disk_soft_mb") or 0),
            int(rec.get("disk_hard_mb") or 0),
            int(rec.get("inode_soft") or 0),
            int(rec.get("inode_hard") or 0),
        )
        if ok:
            ok_cnt += 1
        else:
            errors.append(f"{uname}: {msg}")
    if errors and ok_cnt == 0:
        return False, "; ".join(errors)
    if errors:
        return False, f"Synced {ok_cnt} quota(s), warnings: {'; '.join(errors)}"
    return True, f"Synced {ok_cnt} user quota(s) to kernel successfully."


def enable_kernel_quotas():
    """
    Safely configure and enable Linux kernel disk & inode quotas on the mount backing /home:
      1. Install `quota` (ext*) or `xfsprogs` (xfs) if missing
      2. Back up & update `/etc/fstab` (validated with `findmnt --verify`, auto-rollback on error)
      3. Remount target (or report reboot requirement for XFS root)
      4. Run `quotacheck -cum` + `quotaon -v` (ext*)
      5. Sync any previously saved user quotas
    Returns (ok: bool, message: str, needs_reboot: bool).
    """
    if os.geteuid() != 0:
        return False, "Enabling kernel quotas requires root privileges on the server.", False

    mi = get_home_mount_info()
    mp = mi["mount_point"]
    fs_type = mi["fs_type"]
    steps = []

    if fs_type not in ("ext4", "ext3", "ext2", "xfs"):
        return False, f"Automatic quota setup is supported on ext2/ext3/ext4 and XFS (detected: {fs_type}).", False

    # 1. Ensure quota CLI tools are installed
    need_pkg = None
    if fs_type == "xfs" and not shutil.which("xfs_quota"):
        need_pkg = "xfsprogs"
    elif fs_type.startswith("ext") and (not shutil.which("setquota") or not shutil.which("quotacheck") or not shutil.which("quotaon")):
        need_pkg = "quota"

    if need_pkg:
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        subprocess.run(["apt-get", "update", "-qq"], capture_output=True, stdin=subprocess.DEVNULL, env=env, timeout=120)
        inst = subprocess.run(
            ["apt-get", "install", "-y", need_pkg],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=180,
        )
        if inst.returncode != 0:
            err = (inst.stderr or inst.stdout or "").strip()
            return False, f"Failed to install '{need_pkg}': {err}", False
        steps.append(f"Installed '{need_pkg}'")

    # 2. Backup & update /etc/fstab
    changed, ok_fstab, fstab_msg, _ = _update_fstab_quota_options(mp, fs_type)
    if not ok_fstab:
        return False, fstab_msg, False
    steps.append(fstab_msg)

    # 3. XFS root requires reboot to activate uquota/pquota
    if fs_type == "xfs":
        if mp == "/":
            return (
                True,
                " / ".join(steps) + ". XFS root filesystem requires a server reboot to activate uquota/pquota.",
                True,
            )
        rm = subprocess.run(["mount", "-o", "remount", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
        if rm.returncode != 0:
            return (
                True,
                " / ".join(steps) + f". Live remount of {mp} failed ({(rm.stderr or rm.stdout).strip()}); reboot the server to activate XFS quotas.",
                True,
            )
        steps.append(f"Remounted {mp}")
    else:
        # ext2/ext3/ext4 live remount + quotacheck + quotaon
        rm = subprocess.run(["mount", "-o", "remount", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
        if rm.returncode != 0:
            err = (rm.stderr or rm.stdout or "").strip()
            return (
                False,
                " / ".join(steps) + f". Remount failed: {err}. A server reboot may be required.",
                True,
            )
        steps.append(f"Remounted {mp}")

        # Turn off temporarily if already running so quotacheck can scan safely
        subprocess.run(["quotaoff", "-v", mp], capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
        qc = subprocess.run(["quotacheck", "-cumf", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=180)
        if qc.returncode != 0:
            # Try standard flags without -f
            qc2 = subprocess.run(["quotacheck", "-cum", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=180)
            if qc2.returncode != 0:
                err_qc = (qc2.stderr or qc2.stdout or qc.stderr or "").strip()
                steps.append(f"quotacheck note: {err_qc[:140]}")
        else:
            steps.append(f"Initialized quota DB on {mp}")

        if shutil.which("modprobe"):
            subprocess.run(["modprobe", "quota_v2"], capture_output=True, stdin=subprocess.DEVNULL, timeout=10)

        qo = subprocess.run(["quotaon", "-v", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
        qo_out = (qo.stdout or qo.stderr or "").strip()
        if qo.returncode != 0 and "not supported" in qo_out.lower():
            # Ubuntu cloud kernels ship quota_v2 inside linux-modules-extra-$(uname -r)
            kver = os.uname().release
            env = os.environ.copy()
            env["DEBIAN_FRONTEND"] = "noninteractive"
            inst_mod = subprocess.run(
                ["apt-get", "install", "-y", f"linux-modules-extra-{kver}"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=300,
            )
            if inst_mod.returncode == 0:
                steps.append(f"Installed linux-modules-extra-{kver}")
                subprocess.run(["modprobe", "quota_v2"], capture_output=True, stdin=subprocess.DEVNULL, timeout=10)
                qo = subprocess.run(["quotaon", "-v", mp], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
                qo_out = (qo.stdout or qo.stderr or "").strip()
        if qo.returncode != 0 and "already" not in qo_out.lower() and "busy" not in qo_out.lower():
            return (
                False,
                " / ".join(steps) + f". quotaon failed: {qo_out}. Reboot may be required to activate the quota kernel options.",
                True,
            )
        steps.append(f"Enabled quotas on {mp}")

    # 4. Sync any previously configured user limits
    mi_after = get_home_mount_info()
    if mi_after["kernel_enforced"]:
        ok_sync, sync_msg = apply_all_saved_quotas()
        steps.append(sync_msg)
        return True, " • ".join(steps), False

    return (
        True,
        " • ".join(steps) + " • Restart the server once so the kernel activates the updated /etc/fstab quota options.",
        True,
    )

