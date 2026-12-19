"""Per-user self-service backups: isolated scheduling, creation, listing, download, and restore."""

import gzip
import json
import os
import pwd
import re
import shutil
import subprocess
import tarfile
import threading
import uuid
from datetime import datetime

import backup_mgr
import cron_mgr

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = '/var/lib/lite-cpanel' if os.geteuid() == 0 else os.path.join(BASE_DIR, 'data')
CONFIG_FILE = os.path.join(DATA_DIR, 'user_backup_configs.json')
USER_BACKUP_ROOT = (
    os.path.join(backup_mgr.BACKUP_DIR, 'users')
    if os.geteuid() == 0
    else os.path.join(DATA_DIR, 'user_backups')
)
USER_BACKUP_LOG_FILE = (
    '/var/log/lite-cpanel-user-backups.log'
    if os.geteuid() == 0
    else os.path.join(DATA_DIR, 'user_backups.log')
)

_USERNAME_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
_DB_NAME_RE = re.compile(r'^[A-Za-z0-9_$-]{1,64}$')
_SYSTEM_DBS = frozenset({'information_schema', 'performance_schema', 'mysql', 'sys'})
_TIMESTAMP_RE = re.compile(r'-\d{8}-\d{6}$')
_CONFIG_LOCK = threading.Lock()
_JOBS_LOCK = threading.Lock()
_JOBS = {}

USER_BACKUP_SCHEDULE_PRESETS = [
    ("disabled", "Disabled (Manual Backups Only)"),
    ("0 */12 * * *", "Every 12 Hours"),
    ("0 3 * * *", "Daily at 3:00 AM (Recommended)"),
    ("0 4 * * *", "Daily at 4:00 AM"),
    ("0 3 * * 0", "Weekly (Every Sunday at 3:00 AM)"),
    ("0 3 1 * *", "Monthly (1st of Month at 3:00 AM)"),
]
ALLOWED_USER_CRONS = {val for val, _ in USER_BACKUP_SCHEDULE_PRESETS if val != "disabled"} | {""}


def get_schedule_presets():
    return USER_BACKUP_SCHEDULE_PRESETS


def _validate_username(username):
    u = str(username or '').strip()
    if not u or not _USERNAME_RE.match(u):
        return None
    try:
        import hosting_mgr
        if not hosting_mgr.get_user_data(u):
            return None
    except Exception:
        return None
    return u


def _get_owned_databases(username):
    try:
        import hosting_mgr
        udata = hosting_mgr.get_user_data(username) or {}
        dbs = udata.get('databases') or []
        return sorted({
            d.strip() for d in dbs
            if isinstance(d, str) and _DB_NAME_RE.match(d.strip()) and d.strip().lower() not in _SYSTEM_DBS
        })
    except Exception:
        return []


def _get_user_home(username):
    return os.path.join('/home', username)


def _get_user_backup_dir(username, create=False):
    u = str(username or '').strip()
    if not u or not _USERNAME_RE.match(u):
        return None
    base = os.path.realpath(USER_BACKUP_ROOT) if os.path.exists(USER_BACKUP_ROOT) else os.path.abspath(USER_BACKUP_ROOT)
    d = os.path.abspath(os.path.join(base, u))
    if os.path.commonpath([base, d]) != base or d == base:
        return None
    if create:
        os.makedirs(USER_BACKUP_ROOT, mode=0o700, exist_ok=True)
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            os.chmod(USER_BACKUP_ROOT, 0o700)
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _log_event(username, msg):
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{username}] {msg}\n"
    try:
        os.makedirs(os.path.dirname(USER_BACKUP_LOG_FILE), exist_ok=True)
        with open(USER_BACKUP_LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(line)
    except OSError:
        pass


def _load_all_configs():
    if not os.path.isfile(CONFIG_FILE):
        return {}
    try:
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _save_all_configs(data):
    os.makedirs(os.path.dirname(CONFIG_FILE), mode=0o700, exist_ok=True)
    tmp = f"{CONFIG_FILE}.tmp"
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, CONFIG_FILE)
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass


def _default_user_config():
    return {
        "backup_files": True,
        "backup_mysql": True,
        "schedule": "",
        "retention_count": 5,
        "last_run": "",
        "last_status": "",
        "last_message": "",
    }


def get_user_backup_settings(username):
    cfg = _default_user_config()
    u = str(username or '').strip()
    if not u or not _USERNAME_RE.match(u):
        return cfg
    with _CONFIG_LOCK:
        all_cfg = _load_all_configs()
        raw = all_cfg.get(u)
        if isinstance(raw, dict):
            cfg.update(raw)
    return cfg


def _update_user_last_run(username, status, message):
    with _CONFIG_LOCK:
        all_cfg = _load_all_configs()
        cur = _default_user_config()
        if isinstance(all_cfg.get(username), dict):
            cur.update(all_cfg[username])
        cur['last_run'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cur['last_status'] = status
        cur['last_message'] = str(message or '')[:400]
        all_cfg[username] = cur
        _save_all_configs(all_cfg)


def _sync_user_backup_cron(username, schedule):
    """Add, update, or remove a dedicated root crontab line for one validated user."""
    if os.geteuid() != 0:
        return True
    marker = f"# Lite-cPanel User Backup: {username}"
    runner = os.path.join(BASE_DIR, 'run_user_backups.py')
    lines = cron_mgr.get_raw_crontab()
    filtered = [ln for ln in lines if marker not in ln]
    if schedule:
        filtered.append(f"{schedule} python3 {runner} --user {username} >> {USER_BACKUP_LOG_FILE} 2>&1 {marker}")
    return cron_mgr.write_raw_crontab(filtered)


def save_user_backup_settings(username, backup_files, backup_mysql, schedule, retention_count=5):
    u = _validate_username(username)
    if not u:
        return False, "Invalid hosting account."

    bf = bool(backup_files)
    bm = bool(backup_mysql)
    if not bf and not bm:
        return False, "Enable at least one scope: Website Files or MySQL Databases."

    raw_sched = str(schedule or '').strip()
    sched = '' if raw_sched == 'disabled' else raw_sched
    if sched not in ALLOWED_USER_CRONS:
        return False, "Invalid schedule selected. Choose a predefined interval."

    try:
        ret = max(1, min(30, int(retention_count or 5)))
    except (TypeError, ValueError):
        return False, "Retention count must be between 1 and 30."

    with _CONFIG_LOCK:
        all_cfg = _load_all_configs()
        cur = _default_user_config()
        if isinstance(all_cfg.get(u), dict):
            cur.update(all_cfg[u])
        cur.update({
            "backup_files": bf,
            "backup_mysql": bm,
            "schedule": sched,
            "retention_count": ret,
        })
        all_cfg[u] = cur
        _save_all_configs(all_cfg)

    if not _sync_user_backup_cron(u, sched):
        return False, "Settings saved, but failed to update system cron schedule."
    return True, "Self-service backup settings saved."


def get_enabled_scheduled_users():
    with _CONFIG_LOCK:
        all_cfg = _load_all_configs()
    return sorted(
        u for u, c in all_cfg.items()
        if _USERNAME_RE.match(u) and isinstance(c, dict) and c.get('schedule') in ALLOWED_USER_CRONS and c.get('schedule')
    )


def _human_size(num_bytes):
    val = float(max(0, num_bytes or 0))
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if val < 1024 or unit == 'TB':
            return f"{val:.1f} {unit}" if unit != 'B' else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def _classify_self_backup(filename):
    base = os.path.basename(filename or '')
    low = base.lower()
    if low.startswith('pre-restore-files-') and low.endswith('.tar.gz'):
        return 'files', 'public_html (Pre-restore)', True
    if low.startswith('pre-restore-mysql-') and low.endswith('.sql.gz'):
        stem = base[len('pre-restore-mysql-'):-7]
        return 'mysql', _TIMESTAMP_RE.sub('', stem), True
    if low.startswith('files-') and low.endswith('.tar.gz'):
        return 'files', 'public_html', False
    if low.startswith('mysql-') and low.endswith('.sql.gz'):
        stem = base[len('mysql-'):-7]
        return 'mysql', _TIMESTAMP_RE.sub('', stem), False
    if low.startswith('mysql-') and low.endswith('.sql'):
        stem = base[len('mysql-'):-4]
        return 'mysql', _TIMESTAMP_RE.sub('', stem), False
    return 'unknown', base, False


def _safe_self_backup_path(username, filename):
    if not filename or not isinstance(filename, str):
        return None
    if '/' in filename or '\\' in filename or filename in ('.', '..'):
        return None
    user_dir = _get_user_backup_dir(username, create=False)
    if not user_dir or not os.path.isdir(user_dir):
        return None
    real_dir = os.path.realpath(user_dir)
    candidate = os.path.abspath(os.path.join(real_dir, filename))
    try:
        if os.path.commonpath([real_dir, candidate]) != real_dir or candidate == real_dir:
            return None
    except ValueError:
        return None
    if os.path.islink(candidate):
        return None
    return candidate


def _resolve_owned_system_backup(username, rel_path):
    """Allow access to system /backup files ONLY if they strictly belong to `username`."""
    full = backup_mgr.get_local_backup_filepath(rel_path)
    if not full:
        return None, None, None
    btype, target = backup_mgr.classify_backup_filename(rel_path)
    if btype == 'account' and target == username:
        return full, 'files', 'public_html'
    if btype == 'mysql' and target in _get_owned_databases(username):
        return full, 'mysql', target
    return None, None, None


def list_user_backups(username):
    """Return sorted list of self-service backups + strictly owned system backups, plus storage stats."""
    u = _validate_username(username)
    if not u:
        return [], 0, "0 B"

    items = []
    self_bytes = 0
    owned_dbs = set(_get_owned_databases(u))

    # 1. Self-service backups under /backup/users/<username>/
    user_dir = _get_user_backup_dir(u, create=False)
    if user_dir and os.path.isdir(user_dir):
        for fname in os.listdir(user_dir):
            low = fname.lower()
            if not (low.endswith('.tar.gz') or low.endswith('.sql.gz') or low.endswith('.sql')):
                continue
            fpath = os.path.join(user_dir, fname)
            if not os.path.isfile(fpath) or os.path.islink(fpath):
                continue
            st = os.stat(fpath)
            self_bytes += st.st_size
            btype, target, is_pre = _classify_self_backup(fname)
            items.append({
                'source_type': 'self',
                'filename': fname,
                'display_name': fname,
                'backup_type': btype,
                'target_name': target,
                'is_pre_restore': is_pre,
                'size_bytes': st.st_size,
                'size_human': _human_size(st.st_size),
                'date': datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
                'can_delete': True,
            })

    # 2. Matching admin/system local backups in /backup (read-only download/restore)
    try:
        for b in backup_mgr.get_local_backups():
            btype = b.get('backup_type')
            target = b.get('target_name')
            if (btype == 'account' and target == u) or (btype == 'mysql' and target in owned_dbs):
                fpath = b.get('path')
                size_b = os.path.getsize(fpath) if fpath and os.path.isfile(fpath) else int((b.get('size_mb') or 0) * 1024 * 1024)
                items.append({
                    'source_type': 'system',
                    'filename': b['filename'],
                    'display_name': os.path.basename(b['filename']),
                    'backup_type': 'files' if btype == 'account' else 'mysql',
                    'target_name': 'public_html' if btype == 'account' else target,
                    'is_pre_restore': False,
                    'size_bytes': size_b,
                    'size_human': _human_size(size_b),
                    'date': b.get('date') or '',
                    'can_delete': False,
                })
    except Exception:
        pass

    items.sort(key=lambda x: x['date'], reverse=True)
    return items, self_bytes, _human_size(self_bytes)


def get_downloadable_backup_path(username, source_type, filename):
    u = _validate_username(username)
    if not u:
        return None
    if source_type == 'self':
        candidate = _safe_self_backup_path(u, filename)
        return candidate if candidate and os.path.isfile(candidate) else None
    if source_type == 'system':
        full, _, _ = _resolve_owned_system_backup(u, filename)
        return full
    return None


def delete_user_backup(username, filename):
    u = _validate_username(username)
    if not u:
        return False, "Invalid hosting account."
    fpath = _safe_self_backup_path(u, filename)
    if not fpath or not os.path.isfile(fpath):
        return False, "Backup file not found or cannot be deleted."
    try:
        os.remove(fpath)
        _log_event(u, f"Deleted self-service backup: {os.path.basename(fpath)}")
        return True, f"Deleted backup '{os.path.basename(fpath)}'."
    except OSError as e:
        return False, f"Failed to delete backup: {e}"


def get_admin_user_backup_policy():
    """Return server-wide retention and scope policy controlled by Admin Backup Settings."""
    admin_cfg = backup_mgr.get_backup_settings() or {}
    try:
        keep_latest = max(1, min(10, int(admin_cfg.get('user_backup_keep_latest', 1) or 1)))
    except (TypeError, ValueError):
        keep_latest = 1
    try:
        retention_days = max(0, int(admin_cfg.get('retention_days', 7) or 0))
    except (TypeError, ValueError):
        retention_days = 7
    return {
        'keep_latest': keep_latest,
        'retention_days': retention_days,
        'backup_files': bool(admin_cfg.get('backup_files', True)),
        'backup_mysql': bool(admin_cfg.get('backup_mysql', True)),
    }


def _enforce_retention(username, retention_count=None, retention_days=None):
    """Keep newest `retention_count` backups per category AND drop files older than `retention_days`."""
    user_dir = _get_user_backup_dir(username, create=False)
    if not user_dir or not os.path.isdir(user_dir):
        return
    policy = get_admin_user_backup_policy()
    try:
        keep = max(1, min(30, int(retention_count if retention_count is not None else policy['keep_latest'])))
    except (TypeError, ValueError):
        keep = policy['keep_latest']
    try:
        max_days = max(0, int(retention_days if retention_days is not None else policy['retention_days']))
    except (TypeError, ValueError):
        max_days = policy['retention_days']

    now_ts = datetime.now().timestamp()
    cutoff_ts = (now_ts - max_days * 86400) if max_days > 0 else None

    groups = {}
    for fname in os.listdir(user_dir):
        fpath = os.path.join(user_dir, fname)
        if not os.path.isfile(fpath) or os.path.islink(fpath):
            continue
        btype, target, is_pre = _classify_self_backup(fname)
        if btype not in ('files', 'mysql'):
            continue
        mtime = os.stat(fpath).st_mtime
        if cutoff_ts is not None and mtime < cutoff_ts:
            try:
                os.remove(fpath)
                _log_event(username, f"Retention ({max_days}d) removed expired backup: {os.path.basename(fpath)}")
                continue
            except OSError:
                pass
        key = (btype, target, is_pre)
        groups.setdefault(key, []).append((mtime, fpath))

    for key, entries in groups.items():
        entries.sort(key=lambda pair: pair[0], reverse=True)
        for _, old_path in entries[keep:]:
            try:
                os.remove(old_path)
                _log_event(username, f"Retention (keep {keep}) removed previous backup: {os.path.basename(old_path)}")
            except OSError:
                pass


def _create_files_backup(username, out_path):
    user_home = _get_user_home(username)
    pub_html = os.path.join(user_home, 'public_html')
    if not os.path.isdir(pub_html) or os.path.islink(pub_html):
        return False, f"Directory '/home/{username}/public_html' does not exist."
    tmp_path = f"{out_path}.tmp"
    try:
        with tarfile.open(tmp_path, 'w:gz', dereference=False) as tar:
            tar.add(pub_html, arcname=os.path.join(username, 'public_html'))
        os.replace(tmp_path, out_path)
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        return True, os.path.basename(out_path)
    except Exception as e:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return False, str(e)


def _create_mysql_backup_gz(db_name, out_path):
    import database_mgr
    dump_bin = shutil.which('mysqldump') or shutil.which('mariadb-dump')
    if not dump_bin:
        return False, "mysqldump/mariadb-dump is not installed."
    cnf_path = database_mgr._create_mysql_defaults_file()
    tmp_path = f"{out_path}.tmp"
    try:
        proc = subprocess.Popen(
            [dump_bin, f'--defaults-extra-file={cnf_path}', '--single-transaction', '--quick', db_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        with gzip.open(tmp_path, 'wb') as gz_out:
            shutil.copyfileobj(proc.stdout, gz_out, length=1024 * 1024)
        _, stderr_bytes = proc.communicate(timeout=1800)
        if proc.returncode != 0:
            err = (stderr_bytes or b'').decode('utf-8', errors='replace').strip()
            raise RuntimeError(err or f"mysqldump exited {proc.returncode}")
        os.replace(tmp_path, out_path)
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        return True, os.path.basename(out_path)
    except Exception as e:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return False, str(e)
    finally:
        if cnf_path and os.path.exists(cnf_path):
            try:
                os.remove(cnf_path)
            except OSError:
                pass


def run_user_backup(username, backup_files=None, backup_mysql=None, selected_dbs=None, trigger='manual'):
    """Synchronously execute a self-service backup strictly scoped to `username`."""
    u = _validate_username(username)
    if not u:
        return False, "Invalid hosting account."

    if trigger == 'scheduled':
        try:
            import hosting_mgr
            suspended, _ = hosting_mgr.is_user_suspended(u)
            if suspended:
                _log_event(u, "Skipping scheduled backup (account suspended).")
                return True, "Skipped (account suspended)."
        except Exception:
            pass

    policy = get_admin_user_backup_policy()
    do_files = policy['backup_files'] if backup_files is None else bool(backup_files)
    do_mysql = policy['backup_mysql'] if backup_mysql is None else bool(backup_mysql)
    if not do_files and not do_mysql:
        return False, "Nothing selected to back up."

    user_dir = _get_user_backup_dir(u, create=True)
    ts = datetime.now().strftime('%Y%m%d-%H%M%S')
    created = []
    errors = []

    if do_files:
        out_file = os.path.join(user_dir, f"files-{u}-{ts}.tar.gz")
        ok, info = _create_files_backup(u, out_file)
        if ok:
            created.append(f"files ({info})")
            _log_event(u, f"Created files backup ({trigger}): {info}")
        else:
            errors.append(f"Files: {info}")
            _log_event(u, f"Files backup failed ({trigger}): {info}")

    if do_mysql:
        owned_dbs = _get_owned_databases(u)
        if selected_dbs is not None:
            requested = [d.strip() for d in selected_dbs if isinstance(d, str) and d.strip()]
            # Strictly intersect with owned DBs — never allow dumping another user's DB
            target_dbs = [d for d in requested if d in owned_dbs]
            unowned = [d for d in requested if d not in owned_dbs]
            if unowned:
                errors.append(f"Skipped unowned database(s): {', '.join(unowned[:5])}")
        else:
            target_dbs = owned_dbs

        for db in target_dbs:
            out_sql = os.path.join(user_dir, f"mysql-{db}-{ts}.sql.gz")
            ok, info = _create_mysql_backup_gz(db, out_sql)
            if ok:
                created.append(f"DB {db}")
                _log_event(u, f"Created MySQL backup ({trigger}): {info}")
            else:
                errors.append(f"DB {db}: {info}")
                _log_event(u, f"MySQL backup failed for {db} ({trigger}): {info}")

    _enforce_retention(u, retention_count=policy['keep_latest'], retention_days=policy['retention_days'])

    if created and not errors:
        msg = f"Created {len(created)} backup(s): {', '.join(created)}."
        _update_user_last_run(u, 'ok', msg)
        return True, msg
    if created and errors:
        msg = f"Completed with warnings. Created: {', '.join(created)}. Errors: {'; '.join(errors)}"
        _update_user_last_run(u, 'warning', msg)
        return True, msg
    if not created and not errors:
        msg = "No owned databases or files were found to back up."
        _update_user_last_run(u, 'warning', msg)
        return True, msg
    msg = f"Backup failed: {'; '.join(errors)}"
    _update_user_last_run(u, 'failed', msg)
    return False, msg


def _prune_old_jobs(max_jobs=60):
    if len(_JOBS) <= max_jobs:
        return
    ordered = sorted(_JOBS.items(), key=lambda kv: kv[1].get('created_ts', 0))
    for k, v in ordered[:-max_jobs]:
        if v.get('status') != 'running':
            _JOBS.pop(k, None)


def start_user_backup_job(username, backup_files=True, backup_mysql=True, selected_dbs=None):
    u = _validate_username(username)
    if not u:
        return False, None, "Invalid hosting account."
    if not backup_files and not backup_mysql:
        return False, None, "Select Website Files and/or at least one MySQL Database."

    job_id = uuid.uuid4().hex
    now_dt = datetime.now()
    with _JOBS_LOCK:
        _prune_old_jobs()
        _JOBS[job_id] = {
            'job_id': job_id,
            'owner_username': u,
            'kind': 'backup',
            'status': 'running',
            'message': f"Creating backup for '{u}'...",
            'started_at': now_dt.strftime('%Y-%m-%d %H:%M:%S'),
            'finished_at': None,
            'created_ts': now_dt.timestamp(),
        }

    def _worker():
        ok, msg = False, "Backup failed."
        try:
            ok, msg = run_user_backup(
                u,
                backup_files=backup_files,
                backup_mysql=backup_mysql,
                selected_dbs=selected_dbs,
                trigger='manual',
            )
        except Exception as e:
            ok, msg = False, f"Backup failed: {e}"
        finally:
            with _JOBS_LOCK:
                job = _JOBS.get(job_id)
                if job:
                    job['status'] = 'completed' if ok else 'failed'
                    job['message'] = msg
                    job['finished_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Backup started in the background."


def start_user_restore_job(
    username,
    source_type,
    backup_type,
    source_identifier,
    target_db="",
    clean_replace=False,
    create_safety_backup=True,
    cleanup_source=False,
):
    """Restore ONLY into `username`'s own public_html or owned MySQL database."""
    u = _validate_username(username)
    if not u:
        return False, None, "Invalid hosting account."
    if source_type not in ('self', 'system', 'upload'):
        return False, None, "Invalid backup source."
    if backup_type not in ('files', 'mysql'):
        return False, None, "Invalid backup type."

    work_path = None
    display_name = os.path.basename(str(source_identifier or ''))

    if source_type == 'self':
        work_path = _safe_self_backup_path(u, source_identifier)
        if not work_path or not os.path.isfile(work_path):
            return False, None, "Backup file not found."
        detected_type, _, _ = _classify_self_backup(source_identifier)
        if detected_type in ('files', 'mysql'):
            backup_type = detected_type
    elif source_type == 'system':
        work_path, detected_type, _ = _resolve_owned_system_backup(u, source_identifier)
        if not work_path:
            return False, None, "Backup file not found or does not belong to your account."
        backup_type = detected_type
    elif source_type == 'upload':
        if not source_identifier or not os.path.isfile(source_identifier):
            return False, None, "Uploaded backup file not found."
        work_path = source_identifier

    owned_dbs = _get_owned_databases(u)
    clean_db = ""
    if backup_type == 'mysql':
        clean_db = str(target_db or '').strip()
        if not clean_db or clean_db not in owned_dbs:
            return False, None, "Target database must be an existing database owned by your account."
    else:
        user_home = _get_user_home(u)
        if not os.path.isdir(user_home) or os.path.islink(user_home):
            return False, None, f"Account home directory '/home/{u}' does not exist."

    job_id = uuid.uuid4().hex
    now_dt = datetime.now()
    target_label = clean_db if backup_type == 'mysql' else f"/home/{u}/public_html"
    with _JOBS_LOCK:
        _prune_old_jobs()
        _JOBS[job_id] = {
            'job_id': job_id,
            'owner_username': u,
            'kind': 'restore',
            'status': 'running',
            'message': f"Restoring {display_name} -> {target_label}...",
            'started_at': now_dt.strftime('%Y-%m-%d %H:%M:%S'),
            'finished_at': None,
            'created_ts': now_dt.timestamp(),
        }

    def _worker():
        ok, msg = False, "Restore failed."
        try:
            _log_event(u, f"Starting restore ({source_type}/{backup_type}): {display_name} -> {target_label}")
            user_dir = _get_user_backup_dir(u, create=True)
            ts = datetime.now().strftime('%Y%m%d-%H%M%S')
            safety_note = ""

            if backup_type == 'mysql':
                if create_safety_backup:
                    s_path = os.path.join(user_dir, f"pre-restore-mysql-{clean_db}-{ts}.sql.gz")
                    s_ok, s_info = _create_mysql_backup_gz(clean_db, s_path)
                    if s_ok:
                        safety_note = f" Safety snapshot: {s_info}"
                import database_mgr
                ok, msg = database_mgr.import_database_file(
                    clean_db,
                    work_path,
                    role='user',
                    username=u,
                    disable_fk=True,
                )
                if ok and safety_note:
                    msg = f"{msg} ({safety_note.strip()})"
            else:
                if create_safety_backup:
                    pub_html = os.path.join(_get_user_home(u), 'public_html')
                    if os.path.isdir(pub_html) and not os.path.islink(pub_html):
                        s_path = os.path.join(user_dir, f"pre-restore-files-{u}-{ts}.tar.gz")
                        s_ok, s_info = _create_files_backup(u, s_path)
                        if s_ok:
                            safety_note = f" Safety snapshot: {s_info}"

                user_home = _get_user_home(u)
                dest_dir = os.path.join(user_home, 'public_html')
                try:
                    pw = pwd.getpwnam(u)
                    uid, gid = pw.pw_uid, pw.pw_gid
                except KeyError:
                    st = os.stat(user_home)
                    uid, gid = st.st_uid, st.st_gid

                backup_mgr._extract_tar_safely(
                    work_path,
                    dest_dir,
                    [f"{u}/public_html", "public_html", u],
                    owner_uid=uid,
                    owner_gid=gid,
                    clean_replace=bool(clean_replace),
                )
                ok = True
                msg = f"Restored files to /home/{u}/public_html.{safety_note}"
            _enforce_retention(u)
        except Exception as e:
            ok, msg = False, f"Restore failed: {e}"
        finally:
            if cleanup_source and work_path and os.path.exists(work_path):
                try:
                    os.remove(work_path)
                except OSError:
                    pass
            _log_event(u, f"Restore {'completed' if ok else 'failed'} ({target_label}): {msg}")
            with _JOBS_LOCK:
                job = _JOBS.get(job_id)
                if job:
                    job['status'] = 'completed' if ok else 'failed'
                    job['message'] = msg
                    job['finished_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, f"Restore started in the background for '{target_label}'."


def get_job_status(job_id, username):
    """Return job status strictly scoped to `owner_username`."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job or job.get('owner_username') != username:
            return None
        return {k: v for k, v in job.items() if k != 'owner_username'}

