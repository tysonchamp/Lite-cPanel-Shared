"""Backup configuration, scheduling, and local backup management."""

import ftplib
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import uuid
from datetime import datetime
from cron_mgr import get_raw_crontab, write_raw_crontab

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LEGACY_CONFIG_FILE = os.path.join(BASE_DIR, 'backup_config.json')
if os.geteuid() == 0:
    DATA_DIR = '/var/lib/lite-cpanel'
else:
    DATA_DIR = os.path.join(BASE_DIR, 'data')
CONFIG_FILE = os.path.join(DATA_DIR, 'backup_config.json')
BACKUP_DIR = '/backup'
BACKUP_LOG_FILE = '/var/log/lite-cpanel-backup.log'

_TIMESTAMP_SUFFIX_RE = re.compile(r'-\d{8}-\d{6}$')
_DB_NAME_RE = re.compile(r'^[A-Za-z0-9_$-]{1,64}$')
_SYSTEM_DBS = frozenset({'information_schema', 'performance_schema', 'mysql', 'sys'})
_USERNAME_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
_DOMAIN_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$')

_RESTORE_JOBS = {}
_RESTORE_JOBS_LOCK = threading.Lock()


def _log_backup_event(msg):
    """Appends a timestamped message to the backup/restore log file cleanly."""
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n"
    try:
        os.makedirs(os.path.dirname(BACKUP_LOG_FILE), exist_ok=True)
        with open(BACKUP_LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(line)
    except OSError:
        pass


def get_backup_log(max_lines=150):
    """Returns the tail of /var/log/lite-cpanel-backup.log."""
    if not os.path.exists(BACKUP_LOG_FILE):
        return ""
    try:
        with open(BACKUP_LOG_FILE, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
        return "".join(lines[-max_lines:])
    except OSError as e:
        return f"Unable to read log file: {e}"

def ensure_backup_config_migrated():
    """
    Stores backup configuration outside the Git repository so panel updates
    (git stash / git clean / git pull) never overwrite or reset user settings.
    Migrates any legacy config from cpanel/app/backup_config.json on first access.
    """
    os.makedirs(os.path.dirname(CONFIG_FILE), mode=0o700, exist_ok=True)
    if not os.path.exists(CONFIG_FILE) and os.path.exists(LEGACY_CONFIG_FILE):
        try:
            shutil.copy2(LEGACY_CONFIG_FILE, CONFIG_FILE)
            if os.geteuid() == 0:
                os.chmod(CONFIG_FILE, 0o600)
        except Exception:
            pass
    return CONFIG_FILE

BACKUP_SCHEDULE_PRESETS = [
    ("disabled", "Disabled (Manual Backups Only)"),
    ("0 * * * *", "Every 1 Hour (at :00)"),
    ("0 */2 * * *", "Every 2 Hours"),
    ("0 */3 * * *", "Every 3 Hours"),
    ("0 */6 * * *", "Every 6 Hours"),
    ("0 */12 * * *", "Every 12 Hours"),
    ("0 0 * * *", "Daily at 12:00 AM (Midnight)"),
    ("0 2 * * *", "Daily at 2:00 AM (Recommended)"),
    ("0 4 * * *", "Daily at 4:00 AM"),
    ("0 2 * * 0", "Weekly (Every Sunday at 2:00 AM)"),
    ("0 2 1 * *", "Monthly (1st of Month at 2:00 AM)"),
]
ALLOWED_BACKUP_CRONS = {val for val, _ in BACKUP_SCHEDULE_PRESETS if val != "disabled"} | {""}

def get_backup_schedule_presets():
    """Returns predefined safe backup schedule options."""
    return BACKUP_SCHEDULE_PRESETS

def get_backup_settings():
    default_settings = {
        "backup_mysql": True,
        "backup_files": True,
        "local_enabled": True,
        "ftp_enabled": False,
        "ftp_protocol": "ftp",
        "ftp_host": "",
        "ftp_port": "21",
        "ftp_user": "",
        "ftp_pass": "",
        "ftp_path": "/",
        "s3_enabled": False,
        "s3_endpoint": "https://sfo3.digitaloceanspaces.com",
        "s3_access_key": "",
        "s3_secret_key": "",
        "s3_bucket": "",
        "s3_region": "sfo3",
        "s3_path": "",
        "s3_retention_days": "",
        "retention_days": 7,
        "user_backup_keep_latest": 1,
        "schedule": "0 2 * * *"
    }
    
    cfg_file = ensure_backup_config_migrated()
    if os.path.exists(cfg_file):
        try:
            with open(cfg_file, 'r') as f:
                settings = json.load(f)
                # Merge defaults to handle missing keys
                default_settings.update(settings)
        except Exception:
            pass
            
    return default_settings

def save_backup_settings(settings):
    try:
        if not settings.get('backup_mysql', True) and not settings.get('backup_files', True):
            return False, "Please enable at least one backup scope: MySQL Databases or Website Files."

        proto = (settings.get('ftp_protocol') or 'ftp').strip().lower()
        if proto not in ('ftp', 'ftps', 'sftp'):
            return False, "Invalid remote transfer protocol. Choose FTP, FTPS, or SFTP."
        settings['ftp_protocol'] = proto

        raw_schedule = (settings.get('schedule') or '').strip()
        schedule = '' if raw_schedule == 'disabled' else raw_schedule
        if schedule not in ALLOWED_BACKUP_CRONS:
            return False, "Invalid backup schedule selected. Please choose one of the predefined intervals."
        settings['schedule'] = schedule

        cfg_file = ensure_backup_config_migrated()
        with open(cfg_file, 'w') as f:
            json.dump(settings, f, indent=4)
        if os.geteuid() == 0:
            os.chmod(cfg_file, 0o600)
            
        _update_backup_cron(settings['schedule'])
        return True, "Backup settings saved successfully."
    except Exception as e:
        return False, f"Failed to save settings: {str(e)}"

def _update_backup_cron(schedule):
    """Adds or updates the backup cron job in the system crontab."""
    lines = get_raw_crontab()
    new_lines = []
    
    command = f"python3 {os.path.join(BASE_DIR, 'run_backup.py')} > /var/log/lite-cpanel-backup.log 2>&1"
    
    for line in lines:
        # Filter out old backup jobs
        if 'run_backup.py' not in line:
            new_lines.append(line)
            
    if schedule:
        new_lines.append(f"{schedule} {command}")
        
    write_raw_crontab(new_lines)

def trigger_manual_backup():
    """Start the backup script in the background."""
    script_path = os.path.join(BASE_DIR, 'run_backup.py')
    if not os.path.exists(BACKUP_DIR):
        os.makedirs(BACKUP_DIR, exist_ok=True)
        
    try:
        # Run in background and pipe output to a log file
        log_file = open('/var/log/lite-cpanel-backup.log', 'w')
        subprocess.Popen(['python3', script_path, '--manual'], stdout=log_file, stderr=subprocess.STDOUT)
        return True, "Backup started in the background. Check /var/log/lite-cpanel-backup.log for details."
    except Exception as e:
        return False, f"Failed to start backup: {str(e)}"

def classify_backup_filename(rel_path):
    """
    Infers (backup_type, default_target) from a backup path such as:
    - mysql/mydb-20261216-020000.sql -> ('mysql', 'mydb')
    - accounts/alice/alice-20261216-020000.tar.gz -> ('account', 'alice')
    - example.com/example.com-20261216-020000.tar.gz -> ('domain', 'example.com')
    """
    norm = (rel_path or '').replace('\\', '/').lstrip('/')
    parts = [p for p in norm.split('/') if p]
    base = parts[-1] if parts else ''

    lower = base.lower()
    if lower.endswith('.sql.gz'):
        stem = base[:-7]
        inferred = _TIMESTAMP_SUFFIX_RE.sub('', stem)
        return 'mysql', inferred
    if lower.endswith('.sql'):
        stem = base[:-4]
        inferred = _TIMESTAMP_SUFFIX_RE.sub('', stem)
        return 'mysql', inferred

    if lower.endswith('.tar.gz'):
        stem = base[:-7]
        inferred = _TIMESTAMP_SUFFIX_RE.sub('', stem)
        if len(parts) >= 2 and parts[0] == 'accounts':
            return 'account', parts[1]
        if inferred.endswith('-pre-restore'):
            inferred = inferred[:-12]
        return 'domain', inferred

    return 'unknown', base


def _safe_backup_path(filename):
    """Resolves a backup path inside BACKUP_DIR, blocking traversal and symlinks."""
    if not filename or not isinstance(filename, str):
        return None
    clean_rel = os.path.normpath(filename.replace('\\', '/').lstrip('/'))
    if not clean_rel or clean_rel in ('.', '..') or clean_rel.startswith('..' + os.sep):
        return None

    abs_base = os.path.realpath(BACKUP_DIR)
    candidate = os.path.abspath(os.path.join(abs_base, clean_rel))
    try:
        if os.path.commonpath([abs_base, candidate]) != abs_base or candidate == abs_base:
            return None
    except ValueError:
        return None

    if os.path.islink(candidate):
        return None
    return candidate


def get_local_backup_filepath(filename):
    """Returns verified absolute path for downloading or restoring a local backup."""
    candidate = _safe_backup_path(filename)
    if candidate and os.path.isfile(candidate):
        return candidate
    return None


def get_local_backups():
    """Returns a list of backups in the /backup directory."""
    if not os.path.exists(BACKUP_DIR):
        return []
        
    backups = []
    for root, dirs, files in os.walk(BACKUP_DIR):
        for f in files:
            lower = f.lower()
            if lower.endswith('.tar.gz') or lower.endswith('.sql') or lower.endswith('.sql.gz'):
                filepath = os.path.join(root, f)
                rel_path = os.path.relpath(filepath, BACKUP_DIR).replace('\\', '/')
                btype, target = classify_backup_filename(rel_path)
                stat_res = os.stat(filepath)
                backups.append({
                    'filename': rel_path,
                    'path': filepath,
                    'backup_type': btype,
                    'target_name': target,
                    'size_mb': round(stat_res.st_size / (1024 * 1024), 2),
                    'date': datetime.fromtimestamp(stat_res.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
                })
            
    # Sort newest first
    backups.sort(key=lambda x: x['date'], reverse=True)
    return backups

def delete_local_backup(filename):
    """Deletes a local backup file safely."""
    filepath = _safe_backup_path(filename)
    if not filepath:
        return False, "Invalid backup path."
    
    if os.path.exists(filepath):
        try:
            os.remove(filepath)
            return True, f"Backup {os.path.relpath(filepath, os.path.realpath(BACKUP_DIR))} deleted."
        except Exception as e:
            return False, f"Error deleting backup: {str(e)}"
    return False, "Backup not found."


def _detect_tar_strip_prefix(member_names, candidate_prefixes):
    """Picks a shared top-level prefix to strip when every member sits beneath it."""
    non_empty = [m for m in member_names if m]
    if not non_empty:
        return None
    for prefix in candidate_prefixes:
        clean = (prefix or '').strip('/')
        if not clean:
            continue
        if all(m == clean or m.startswith(clean + '/') for m in non_empty):
            return clean
    return None


def _validate_and_prepare_tar_members(tar, dest_dir, candidate_prefixes):
    """
    Validates every tar member against tar-slip, unsafe symlinks/hardlinks,
    and special device nodes BEFORE extracting anything.
    Returns (strip_prefix, [(member, rel_dest_path), ...]).
    """
    real_dest = os.path.realpath(dest_dir)
    normalized = []
    for member in tar.getmembers():
        if member.isdev() or member.isfifo():
            raise ValueError(f"Refusing to extract special device/FIFO entry: {member.name}")
        raw_name = (member.name or '').replace('\\', '/')
        if raw_name.startswith('/'):
            raise ValueError(f"Unsafe absolute path in archive: {member.name}")
        while raw_name.startswith('./'):
            raw_name = raw_name[2:]
        raw_name = raw_name.rstrip('/')
        if raw_name in ('', '.'):
            continue
        parts = [p for p in raw_name.split('/') if p and p != '.']
        if any(p == '..' for p in parts):
            raise ValueError(f"Unsafe path traversal in archive: {member.name}")
        normalized.append((member, '/'.join(parts)))

    strip_prefix = _detect_tar_strip_prefix([n for _, n in normalized], candidate_prefixes)

    prepared = []
    for member, norm_name in normalized:
        rel_name = norm_name
        if strip_prefix:
            if norm_name == strip_prefix:
                continue
            rel_name = norm_name[len(strip_prefix) + 1:]
        if not rel_name:
            continue

        rel_parts = [p for p in rel_name.split('/') if p and p != '.']
        if any(p == '..' for p in rel_parts):
            raise ValueError(f"Unsafe relative path after prefix strip: {member.name}")

        target_path = os.path.abspath(os.path.join(real_dest, *rel_parts))
        if os.path.commonpath([real_dest, target_path]) != real_dest or target_path == real_dest:
            raise ValueError(f"Archive entry escapes destination: {member.name}")

        if member.issym() or member.islnk():
            link_raw = (member.linkname or '').replace('\\', '/')
            if not link_raw or link_raw.startswith('/'):
                raise ValueError(f"Unsafe absolute link target in archive: {member.name} -> {member.linkname}")
            if member.issym():
                link_resolved = os.path.abspath(os.path.join(os.path.dirname(target_path), link_raw))
            else:
                if strip_prefix and (link_raw == strip_prefix or link_raw.startswith(strip_prefix + '/')):
                    link_raw = link_raw[len(strip_prefix) + 1:]
                link_resolved = os.path.abspath(os.path.join(real_dest, link_raw))
            if os.path.commonpath([real_dest, link_resolved]) != real_dest:
                raise ValueError(f"Archive link escapes destination: {member.name} -> {member.linkname}")
            resolved_linkname = link_raw
        else:
            resolved_linkname = None

        prepared.append((member, target_path, resolved_linkname))
    return prepared


def _apply_ownership(path, owner_uid, owner_gid):
    """Changes ownership without following symlinks when running as root."""
    if owner_uid is None or owner_gid is None or os.geteuid() != 0:
        return
    try:
        os.lchown(path, owner_uid, owner_gid)
    except OSError:
        pass


def _extract_tar_safely(tar_path, dest_dir, candidate_prefixes, owner_uid=None, owner_gid=None, clean_replace=False):
    """Safely extracts a .tar.gz archive into `dest_dir` with optional clean replace and chown."""
    os.makedirs(dest_dir, mode=0o755, exist_ok=True)
    _apply_ownership(dest_dir, owner_uid, owner_gid)

    with tarfile.open(tar_path, 'r:gz') as tar:
        prepared = _validate_and_prepare_tar_members(tar, dest_dir, candidate_prefixes)

        if clean_replace:
            for entry in os.listdir(dest_dir):
                entry_path = os.path.join(dest_dir, entry)
                if os.path.islink(entry_path) or os.path.isfile(entry_path):
                    os.unlink(entry_path)
                elif os.path.isdir(entry_path):
                    shutil.rmtree(entry_path)

        dir_modes = []
        for member, target_path, resolved_linkname in prepared:
            parent_dir = os.path.dirname(target_path)
            if not os.path.exists(parent_dir):
                os.makedirs(parent_dir, mode=0o755, exist_ok=True)
                _apply_ownership(parent_dir, owner_uid, owner_gid)

            if member.isdir():
                os.makedirs(target_path, exist_ok=True)
                _apply_ownership(target_path, owner_uid, owner_gid)
                dir_modes.append((target_path, (member.mode & 0o777) or 0o755))
            elif member.issym():
                if os.path.lexists(target_path):
                    if os.path.isdir(target_path) and not os.path.islink(target_path):
                        shutil.rmtree(target_path)
                    else:
                        os.unlink(target_path)
                os.symlink(resolved_linkname, target_path)
                _apply_ownership(target_path, owner_uid, owner_gid)
            elif member.islnk():
                real_dest = os.path.realpath(dest_dir)
                link_src = os.path.abspath(os.path.join(real_dest, resolved_linkname))
                if os.path.lexists(target_path):
                    os.unlink(target_path)
                if os.path.exists(link_src):
                    os.link(link_src, target_path)
                    _apply_ownership(target_path, owner_uid, owner_gid)
            elif member.isreg():
                src_fp = tar.extractfile(member)
                if src_fp is None:
                    continue
                if os.path.islink(target_path):
                    os.unlink(target_path)
                with src_fp, open(target_path, 'wb') as out_fp:
                    shutil.copyfileobj(src_fp, out_fp, length=1024 * 1024)
                mode = (member.mode & 0o777) or 0o644
                os.chmod(target_path, mode)
                _apply_ownership(target_path, owner_uid, owner_gid)

        # Apply directory modes bottom-up so read-only dir permissions don't block child writes
        for dir_path, mode in reversed(dir_modes):
            try:
                os.chmod(dir_path, mode)
            except OSError:
                pass


def _create_safety_tar_backup(source_dir, label, arcname):
    """Creates a pre-restore tar.gz snapshot under /backup/pre-restore."""
    if not os.path.isdir(source_dir):
        return None
    ts = datetime.now().strftime('%Y%m%d-%H%M%S')
    pre_dir = os.path.join(BACKUP_DIR, 'pre-restore')
    os.makedirs(pre_dir, exist_ok=True)
    out_path = os.path.join(pre_dir, f"{label}-pre-restore-{ts}.tar.gz")
    with tarfile.open(out_path, 'w:gz') as tar:
        tar.add(source_dir, arcname=arcname)
    return out_path


def _create_safety_sql_backup(db_name):
    """Dumps existing MySQL database before restoring over it."""
    import database_mgr
    conn = database_mgr.get_mysql_connection()
    if not conn:
        return None
    try:
        with conn.cursor() as cursor:
            cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
            if not cursor.fetchone():
                return None
    finally:
        conn.close()

    dump_bin = shutil.which('mysqldump') or shutil.which('mariadb-dump')
    if not dump_bin:
        return None
    ts = datetime.now().strftime('%Y%m%d-%H%M%S')
    pre_dir = os.path.join(BACKUP_DIR, 'pre-restore')
    os.makedirs(pre_dir, exist_ok=True)
    out_path = os.path.join(pre_dir, f"{db_name}-pre-restore-{ts}.sql")
    cnf_path = database_mgr._create_mysql_defaults_file()
    try:
        with open(out_path, 'w', encoding='utf-8') as sql_out:
            subprocess.run(
                [dump_bin, f"--defaults-extra-file={cnf_path}", db_name],
                stdout=sql_out,
                stderr=subprocess.PIPE,
                check=True,
            )
        return out_path
    finally:
        if cnf_path and os.path.exists(cnf_path):
            try:
                os.remove(cnf_path)
            except OSError:
                pass


def restore_mysql_backup(sql_path, target_db, create_missing=True, create_safety_backup=False):
    """Restores a .sql or .sql.gz backup into `target_db`."""
    import database_mgr
    target_db = (target_db or '').strip()
    if not target_db or not _DB_NAME_RE.match(target_db) or target_db.lower() in _SYSTEM_DBS:
        return False, "Invalid target database name."

    if not os.path.isfile(sql_path):
        return False, f"Backup file not found: {sql_path}"

    safety_path = None
    try:
        if create_safety_backup:
            safety_path = _create_safety_sql_backup(target_db)

        if create_missing:
            conn = database_mgr.get_mysql_connection()
            if not conn:
                return False, "Could not connect to MySQL/MariaDB server."
            try:
                with conn.cursor() as cursor:
                    cursor.execute(
                        f"CREATE DATABASE IF NOT EXISTS `{target_db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                    )
                conn.commit()
            finally:
                conn.close()

        ok, msg = database_mgr.import_database_file(
            target_db,
            sql_path,
            role='admin',
            disable_fk=True,
        )
        if ok and safety_path:
            msg = f"{msg} (Pre-restore backup saved: {os.path.relpath(safety_path, BACKUP_DIR)})"
        return ok, msg
    except Exception as e:
        return False, f"Database restore failed: {e}"


def restore_account_backup(tar_path, target_user, source_user=None, clean_replace=False, create_safety_backup=False):
    """Restores a shared user archive into `/home/<target_user>/public_html` preserving user ownership."""
    target_user = (target_user or '').strip()
    if not target_user or not _USERNAME_RE.match(target_user):
        return False, "Invalid target username."

    user_home = os.path.join('/home', target_user)
    if not os.path.isdir(user_home) or os.path.islink(user_home):
        return False, f"Home directory '/home/{target_user}' does not exist."

    try:
        pw = pwd.getpwnam(target_user)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        stat_home = os.stat(user_home)
        uid, gid = stat_home.st_uid, stat_home.st_gid

    dest_dir = os.path.join(user_home, 'public_html')
    candidates = [
        f"{target_user}/public_html",
        f"{source_user}/public_html" if source_user else "",
        "public_html",
        target_user,
        source_user or "",
    ]
    safety_path = None
    try:
        if create_safety_backup and os.path.isdir(dest_dir):
            safety_path = _create_safety_tar_backup(dest_dir, target_user, os.path.join(target_user, 'public_html'))
        _extract_tar_safely(
            tar_path,
            dest_dir,
            candidates,
            owner_uid=uid,
            owner_gid=gid,
            clean_replace=clean_replace,
        )
        msg = f"Restored files to /home/{target_user}/public_html (owner {target_user})."
        if safety_path:
            msg += f" Pre-restore backup: {os.path.relpath(safety_path, BACKUP_DIR)}"
        return True, msg
    except Exception as e:
        return False, f"Account restore failed: {e}"


def restore_domain_backup(tar_path, target_domain, source_domain=None, clean_replace=False, create_safety_backup=False):
    """Restores a `/var/www` domain archive into `/var/www/<target_domain>`."""
    target_domain = (target_domain or '').strip()
    if not target_domain or target_domain in ('.', '..', 'html') or '..' in target_domain or not _DOMAIN_RE.match(target_domain):
        return False, "Invalid target domain name."

    dest_dir = os.path.join('/var/www', target_domain)
    uid = gid = None
    if os.path.isdir(dest_dir):
        st = os.stat(dest_dir)
        uid, gid = st.st_uid, st.st_gid
    else:
        try:
            www_pw = pwd.getpwnam('www-data')
            uid, gid = www_pw.pw_uid, www_pw.pw_gid
        except KeyError:
            pass

    candidates = [target_domain, source_domain or ""]
    safety_path = None
    try:
        if create_safety_backup and os.path.isdir(dest_dir):
            safety_path = _create_safety_tar_backup(dest_dir, target_domain, target_domain)
        _extract_tar_safely(
            tar_path,
            dest_dir,
            candidates,
            owner_uid=uid,
            owner_gid=gid,
            clean_replace=clean_replace,
        )
        msg = f"Restored files to /var/www/{target_domain}."
        if safety_path:
            msg += f" Pre-restore backup: {os.path.relpath(safety_path, BACKUP_DIR)}"
        return True, msg
    except Exception as e:
        return False, f"Domain restore failed: {e}"


def list_s3_backups():
    """Lists restorable backup objects stored in the configured S3 / Spaces bucket."""
    settings = get_backup_settings()
    if not settings.get('s3_bucket') or not settings.get('s3_access_key') or not settings.get('s3_secret_key'):
        return False, "S3 / Spaces credentials are not configured.", []
    try:
        import boto3
    except ImportError:
        return False, "boto3 is not installed. Run 'pip install boto3' first.", []

    import run_backup
    endpoint = (settings.get('s3_endpoint') or '').strip() or None
    bucket = (settings.get('s3_bucket') or '').strip()
    region = (settings.get('s3_region') or '').strip() or None
    s3_prefix = run_backup.normalize_s3_prefix(settings.get('s3_path', ''))
    list_prefix = f"{s3_prefix}/" if s3_prefix else ""

    try:
        session = boto3.session.Session()
        client = session.client(
            's3',
            region_name=region,
            endpoint_url=endpoint,
            aws_access_key_id=settings.get('s3_access_key'),
            aws_secret_access_key=settings.get('s3_secret_key'),
        )
        paginator = client.get_paginator('list_objects_v2')
        items = []
        for page in paginator.paginate(Bucket=bucket, Prefix=list_prefix):
            for obj in page.get('Contents', []):
                key = obj.get('Key', '')
                lower = key.lower()
                if not (lower.endswith('.tar.gz') or lower.endswith('.sql') or lower.endswith('.sql.gz')):
                    continue
                rel = key[len(list_prefix):] if (list_prefix and key.startswith(list_prefix)) else key
                btype, target = classify_backup_filename(rel)
                last_mod = obj.get('LastModified')
                date_str = last_mod.strftime('%Y-%m-%d %H:%M:%S') if last_mod else ''
                items.append({
                    's3_key': key,
                    'filename': rel,
                    'backup_type': btype,
                    'target_name': target,
                    'size_mb': round((obj.get('Size') or 0) / (1024 * 1024), 2),
                    'date': date_str,
                })
        items.sort(key=lambda x: x['date'], reverse=True)
        return True, f"Found {len(items)} backup object(s) in '{bucket}'.", items
    except Exception as e:
        return False, f"Failed to list S3 backups: {e}", []


def _validate_ftp_settings(settings):
    host = (settings.get('ftp_host') or '').strip()
    user = (settings.get('ftp_user') or '').strip()
    proto = (settings.get('ftp_protocol') or 'ftp').strip().lower()
    if proto not in ('ftp', 'ftps', 'sftp'):
        proto = 'ftp'
    default_port = 22 if proto == 'sftp' else 21
    try:
        port = int(settings.get('ftp_port') or default_port)
    except (TypeError, ValueError):
        return False, None, "Remote FTP/SFTP port must be a valid integer."
    if not host or host.startswith('-') or not re.fullmatch(r'[A-Za-z0-9._:\[\]-]{1,253}', host):
        return False, None, "Remote FTP/SFTP host is not configured or invalid."
    if not user or user.startswith('-') or any(ch.isspace() for ch in user):
        return False, None, "Remote FTP/SFTP username is not configured or invalid."
    if port < 1 or port > 65535:
        return False, None, "Remote FTP/SFTP port must be between 1 and 65535."
    remote_path = (settings.get('ftp_path') or '/').strip() or '/'
    return True, {
        'protocol': proto,
        'host': host,
        'port': port,
        'user': user,
        'password': settings.get('ftp_pass') or '',
        'remote_path': remote_path,
    }, ""


def open_ftp_client(settings):
    """Connect and authenticate to FTP or FTPS server."""
    ok, cfg, err = _validate_ftp_settings(settings)
    if not ok:
        raise ValueError(err)
    client = ftplib.FTP_TLS() if cfg['protocol'] == 'ftps' else ftplib.FTP()
    client.connect(cfg['host'], cfg['port'], timeout=20)
    client.login(cfg['user'], cfg['password'])
    if cfg['protocol'] == 'ftps':
        client.prot_p()
    return client, cfg


def sftp_run_batch(settings, batch_lines, timeout=600):
    """Execute an OpenSSH `sftp` batch using SSH_ASKPASS without shell=True."""
    ok, cfg, err = _validate_ftp_settings(settings)
    if not ok:
        return False, "", err
    if not shutil.which('sftp'):
        return False, "", "OpenSSH `sftp` client is not installed on this server."

    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    known_hosts = os.path.join(DATA_DIR, 'backup_known_hosts')
    tmp_dir = tempfile.mkdtemp(prefix='lite_sftp_')
    os.chmod(tmp_dir, 0o700)
    try:
        askpass = os.path.join(tmp_dir, 'askpass.sh')
        with open(askpass, 'w', encoding='utf-8') as f:
            f.write("#!/bin/sh\nprintf '%s\\n' \"$LITE_SFTP_PASS\"\n")
        os.chmod(askpass, 0o700)

        batch_path = os.path.join(tmp_dir, 'batch.txt')
        with open(batch_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(batch_lines) + '\n')

        env = os.environ.copy()
        env['DISPLAY'] = 'lite-cpanel:0'
        env['SSH_ASKPASS'] = askpass
        env['SSH_ASKPASS_REQUIRE'] = 'force'
        env['LITE_SFTP_PASS'] = cfg['password']

        cmd = [
            'sftp',
            '-b', batch_path,
            '-P', str(cfg['port']),
            '-o', 'ConnectTimeout=15',
            '-o', f'UserKnownHostsFile={known_hosts}',
            '-o', 'StrictHostKeyChecking=accept-new',
            f"{cfg['user']}@{cfg['host']}",
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            start_new_session=True,
        )
        if res.returncode != 0:
            err_txt = (res.stderr or res.stdout or f"sftp exited {res.returncode}").strip()
            return False, res.stdout, err_txt
        return True, res.stdout, ""
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _walk_ftp_dir(client, base_dir, rel_dir="", depth=0, max_depth=3):
    items = []
    if depth > max_depth:
        return items
    target = base_dir if not rel_dir else f"{base_dir.rstrip('/')}/{rel_dir}"
    try:
        client.cwd(target)
    except Exception:
        return items

    entries = []
    try:
        for name, facts in client.mlsd():
            if name in ('.', '..'):
                continue
            etype = (facts.get('type') or '').lower()
            size = int(facts.get('size') or 0) if str(facts.get('size') or '').isdigit() else 0
            modify = facts.get('modify') or ''
            date_str = ''
            if len(modify) >= 14 and modify[:14].isdigit():
                try:
                    date_str = datetime.strptime(modify[:14], '%Y%m%d%H%M%S').strftime('%Y-%m-%d %H:%M:%S')
                except ValueError:
                    pass
            entries.append((name, etype == 'dir', size, date_str))
    except Exception:
        # Fallback LIST parser
        lines = []
        client.retrlines('LIST', lines.append)
        for ln in lines:
            parts = ln.split(None, 8)
            if len(parts) < 9:
                continue
            perms, size_s, name = parts[0], parts[4], parts[8]
            if name in ('.', '..'):
                continue
            is_dir = perms.startswith('d')
            size = int(size_s) if size_s.isdigit() else 0
            date_str = ' '.join(parts[5:8])
            entries.append((name, is_dir, size, date_str))

    for name, is_dir, size, date_str in entries:
        sub_rel = f"{rel_dir}/{name}" if rel_dir else name
        if is_dir:
            items.extend(_walk_ftp_dir(client, base_dir, sub_rel, depth + 1, max_depth))
        else:
            low = name.lower()
            if low.endswith('.tar.gz') or low.endswith('.sql') or low.endswith('.sql.gz'):
                btype, btarget = classify_backup_filename(sub_rel)
                items.append({
                    'remote_path': f"{base_dir.rstrip('/')}/{sub_rel}",
                    'filename': sub_rel,
                    'backup_type': btype,
                    'target_name': btarget,
                    'size_mb': round(size / (1024 * 1024), 2),
                    'date': date_str,
                })
    return items


def _walk_sftp_dir(settings, base_dir, rel_dir="", depth=0, max_depth=3):
    items = []
    if depth > max_depth:
        return items
    target = base_dir if not rel_dir else f"{base_dir.rstrip('/')}/{rel_dir}"
    ok, out, err = sftp_run_batch(settings, [f"ls -la {shlex.quote(target)}"], timeout=60)
    if not ok:
        if depth == 0:
            raise RuntimeError(err)
        return items

    subdirs = []
    for ln in out.splitlines():
        s = ln.strip()
        if not s or s.startswith('sftp>') or s.startswith('total '):
            continue
        parts = s.split(None, 8)
        if len(parts) < 9:
            continue
        perms, size_s, name = parts[0], parts[4], parts[8]
        if name in ('.', '..'):
            continue
        sub_rel = f"{rel_dir}/{name}" if rel_dir else name
        if perms.startswith('d'):
            subdirs.append(sub_rel)
        elif perms.startswith('-'):
            low = name.lower()
            if low.endswith('.tar.gz') or low.endswith('.sql') or low.endswith('.sql.gz'):
                size = int(size_s) if size_s.isdigit() else 0
                btype, btarget = classify_backup_filename(sub_rel)
                items.append({
                    'remote_path': f"{base_dir.rstrip('/')}/{sub_rel}",
                    'filename': sub_rel,
                    'backup_type': btype,
                    'target_name': btarget,
                    'size_mb': round(size / (1024 * 1024), 2),
                    'date': ' '.join(parts[5:8]),
                })

    for sub in subdirs:
        items.extend(_walk_sftp_dir(settings, base_dir, sub, depth + 1, max_depth))
    return items


def list_ftp_backups():
    """Lists restorable backups from the configured Remote FTP / FTPS / SFTP server."""
    settings = get_backup_settings()
    ok, cfg, err = _validate_ftp_settings(settings)
    if not ok:
        return False, err, []

    base_dir = cfg['remote_path'] or '/'
    try:
        if cfg['protocol'] == 'sftp':
            items = _walk_sftp_dir(settings, base_dir)
        else:
            client, _ = open_ftp_client(settings)
            try:
                items = _walk_ftp_dir(client, base_dir)
            finally:
                try:
                    client.quit()
                except Exception:
                    pass
        items.sort(key=lambda x: x.get('date') or '', reverse=True)
        return True, f"Found {len(items)} backup file(s) on {cfg['protocol'].upper()} server {cfg['host']}.", items
    except Exception as e:
        return False, f"Failed to list {cfg['protocol'].upper()} backups: {e}", []


def download_ftp_backup(remote_path, local_dest):
    """Download a backup file from the configured FTP / FTPS / SFTP server to local_dest."""
    settings = get_backup_settings()
    ok, cfg, err = _validate_ftp_settings(settings)
    if not ok:
        raise ValueError(err)
    if not remote_path or '..' in remote_path.split('/'):
        raise ValueError("Invalid remote backup path.")

    if cfg['protocol'] == 'sftp':
        ok_dl, _, err_dl = sftp_run_batch(
            settings,
            [f"get {shlex.quote(remote_path)} {shlex.quote(local_dest)}"],
            timeout=1800,
        )
        if not ok_dl:
            raise RuntimeError(f"SFTP download failed: {err_dl}")
        return

    client, _ = open_ftp_client(settings)
    try:
        with open(local_dest, 'wb') as fp:
            client.retrbinary(f"RETR {remote_path}", fp.write)
    finally:
        try:
            client.quit()
        except Exception:
            pass


def _prune_old_restore_jobs(max_jobs=30):
    if len(_RESTORE_JOBS) <= max_jobs:
        return
    ordered = sorted(_RESTORE_JOBS.items(), key=lambda kv: kv[1].get('created_ts', 0))
    for k, v in ordered[:-max_jobs]:
        if v.get('status') != 'running':
            _RESTORE_JOBS.pop(k, None)


def start_restore_job(
    source_type,
    backup_type,
    target_name,
    source_identifier,
    clean_replace=False,
    create_missing=True,
    create_safety_backup=False,
    cleanup_source=False,
):
    """
    Launches a background backup restore job so large DB dumps / web archives never hit proxy timeouts.
    `source_type` is one of: 'local', 's3', 'upload'.
    """
    if source_type not in ('local', 's3', 'ftp', 'upload'):
        return False, None, "Invalid restore source type."
    if backup_type not in ('mysql', 'account', 'domain'):
        return False, None, "Unsupported backup type. Choose Database (MySQL), User Account, or Domain."

    local_path = None
    display_name = source_identifier
    source_hint = None

    if source_type == 'local':
        local_path = get_local_backup_filepath(source_identifier)
        if not local_path:
            return False, None, "Local backup file not found or invalid."
        _, source_hint = classify_backup_filename(source_identifier)
    elif source_type == 'upload':
        if not source_identifier or not os.path.isfile(source_identifier):
            return False, None, "Uploaded backup file not found."
        local_path = source_identifier
        display_name = os.path.basename(source_identifier)
    elif source_type == 's3':
        if not source_identifier or '..' in source_identifier.split('/'):
            return False, None, "Invalid S3 object key."
        settings = get_backup_settings()
        if not settings.get('s3_bucket') or not settings.get('s3_access_key') or not settings.get('s3_secret_key'):
            return False, None, "S3 / Spaces credentials are not configured."
        _, source_hint = classify_backup_filename(source_identifier)
    elif source_type == 'ftp':
        if not source_identifier or '..' in source_identifier.split('/'):
            return False, None, "Invalid remote FTP/SFTP path."
        settings = get_backup_settings()
        ok_ftp, _, err_ftp = _validate_ftp_settings(settings)
        if not ok_ftp:
            return False, None, err_ftp
        _, source_hint = classify_backup_filename(source_identifier)

    # Pre-validate target name synchronously for immediate user feedback
    target_clean = (target_name or '').strip()
    if backup_type == 'mysql':
        if not target_clean or not _DB_NAME_RE.match(target_clean) or target_clean.lower() in _SYSTEM_DBS:
            return False, None, "Invalid target MySQL database name."
    elif backup_type == 'account':
        if not target_clean or not _USERNAME_RE.match(target_clean):
            return False, None, "Invalid target shared username."
        user_home = os.path.join('/home', target_clean)
        if not os.path.isdir(user_home) or os.path.islink(user_home):
            return False, None, f"Shared user home '/home/{target_clean}' does not exist."
    elif backup_type == 'domain':
        if not target_clean or target_clean in ('.', '..', 'html') or '..' in target_clean or not _DOMAIN_RE.match(target_clean):
            return False, None, "Invalid target domain name."

    job_id = uuid.uuid4().hex
    now_dt = datetime.now()
    with _RESTORE_JOBS_LOCK:
        _prune_old_restore_jobs()
        _RESTORE_JOBS[job_id] = {
            'job_id': job_id,
            'status': 'running',
            'source_type': source_type,
            'backup_type': backup_type,
            'target_name': target_clean,
            'filename': display_name,
            'message': f"Restoring {display_name} -> {target_clean}...",
            'started_at': now_dt.strftime('%Y-%m-%d %H:%M:%S'),
            'finished_at': None,
            'created_ts': now_dt.timestamp(),
        }

    def _worker():
        tmp_s3_path = None
        ok = False
        msg = "Restore failed."
        try:
            _log_backup_event(f"Starting restore ({source_type}/{backup_type}): {display_name} -> {target_clean}")
            work_path = local_path
            if source_type == 's3':
                import boto3
                settings = get_backup_settings()
                endpoint = (settings.get('s3_endpoint') or '').strip() or None
                bucket = (settings.get('s3_bucket') or '').strip()
                region = (settings.get('s3_region') or '').strip() or None
                os.makedirs('/tmp/lite_cpanel_restore', exist_ok=True)
                ext = '.tar.gz' if source_identifier.lower().endswith('.tar.gz') else ('.sql.gz' if source_identifier.lower().endswith('.sql.gz') else '.sql')
                tmp_s3_path = os.path.join('/tmp/lite_cpanel_restore', f"s3_{job_id}{ext}")
                client = boto3.session.Session().client(
                    's3',
                    region_name=region,
                    endpoint_url=endpoint,
                    aws_access_key_id=settings.get('s3_access_key'),
                    aws_secret_access_key=settings.get('s3_secret_key'),
                )
                _log_backup_event(f"Downloading s3://{bucket}/{source_identifier}...")
                client.download_file(bucket, source_identifier, tmp_s3_path)
                work_path = tmp_s3_path
            elif source_type == 'ftp':
                os.makedirs('/tmp/lite_cpanel_restore', exist_ok=True)
                ext = '.tar.gz' if source_identifier.lower().endswith('.tar.gz') else ('.sql.gz' if source_identifier.lower().endswith('.sql.gz') else '.sql')
                tmp_s3_path = os.path.join('/tmp/lite_cpanel_restore', f"ftp_{job_id}{ext}")
                _log_backup_event(f"Downloading remote FTP/SFTP file {source_identifier}...")
                download_ftp_backup(source_identifier, tmp_s3_path)
                work_path = tmp_s3_path

            if backup_type == 'mysql':
                ok, msg = restore_mysql_backup(
                    work_path,
                    target_clean,
                    create_missing=create_missing,
                    create_safety_backup=create_safety_backup,
                )
            elif backup_type == 'account':
                ok, msg = restore_account_backup(
                    work_path,
                    target_clean,
                    source_user=source_hint,
                    clean_replace=clean_replace,
                    create_safety_backup=create_safety_backup,
                )
            elif backup_type == 'domain':
                ok, msg = restore_domain_backup(
                    work_path,
                    target_clean,
                    source_domain=source_hint,
                    clean_replace=clean_replace,
                    create_safety_backup=create_safety_backup,
                )
        except Exception as e:
            ok = False
            msg = f"Restore failed: {e}"
        finally:
            for cleanup_p in (tmp_s3_path, local_path if cleanup_source else None):
                if cleanup_p and os.path.exists(cleanup_p):
                    try:
                        os.remove(cleanup_p)
                    except OSError:
                        pass
            _log_backup_event(f"Restore {'completed' if ok else 'failed'} ({target_clean}): {msg}")
            with _RESTORE_JOBS_LOCK:
                job = _RESTORE_JOBS.get(job_id)
                if job:
                    job['status'] = 'completed' if ok else 'failed'
                    job['message'] = msg
                    job['finished_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return True, job_id, f"Restore started in background for '{target_clean}'."


def get_restore_job_status(job_id):
    """Returns status dictionary for a restore job ID."""
    with _RESTORE_JOBS_LOCK:
        job = _RESTORE_JOBS.get(job_id)
        return dict(job) if job else None
