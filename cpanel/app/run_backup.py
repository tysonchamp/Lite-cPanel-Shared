import os
import re
import sys
import json
import subprocess
import tarfile
import time
import ftplib
import shlex
import shutil
from datetime import datetime, timedelta, timezone

try:
    import boto3
except ImportError:
    boto3 = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
import backup_mgr

PASSWORDS_FILE = '/var/lib/lite-cpanel/.passwords'
BACKUP_DIR = '/backup'
TEMP_DIR = '/tmp/lite_cpanel_backups'

def log(msg):
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}")
    sys.stdout.flush()

def get_settings():
    cfg_file = backup_mgr.ensure_backup_config_migrated()
    if os.path.exists(cfg_file):
        try:
            with open(cfg_file, 'r') as f:
                return json.load(f)
        except Exception as e:
            log(f"Error reading config: {e}")
    return {}

def get_mysql_password():
    password = ''
    if os.path.exists(PASSWORDS_FILE):
        with open(PASSWORDS_FILE, 'r') as f:
            for line in f:
                if line.startswith('MySQL Root Password:'):
                    password = line.split(':', 1)[1].strip()
                    break
    return password

BACKUP_TIMESTAMP_RE = re.compile(r'-\d{8}-\d{6}\.(?:sql|tar\.gz)$')

def normalize_s3_prefix(raw_path):
    """Normalizes an S3 folder prefix into 'dir/sub' or '' for bucket root."""
    if not raw_path:
        return ''
    parts = [p for p in str(raw_path).strip().replace('\\', '/').split('/') if p and p not in ('.', '..')]
    return '/'.join(parts)

def cleanup_s3_backups(client, bucket, s3_prefix, retention_days):
    """Deletes expired Lite-cPanel backup objects in S3/Spaces under s3_prefix."""
    if retention_days <= 0:
        return

    log(f"Cleaning up S3 backups older than {retention_days} days in '{bucket}/{s3_prefix or ''}'...")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    list_prefix = f"{s3_prefix}/" if s3_prefix else ""

    paginator = client.get_paginator('list_objects_v2')
    to_delete = []

    for page in paginator.paginate(Bucket=bucket, Prefix=list_prefix):
        for obj in page.get('Contents', []):
            key = obj.get('Key', '')
            if not BACKUP_TIMESTAMP_RE.search(key):
                continue

            last_modified = obj.get('LastModified')
            if not last_modified:
                continue
            if last_modified.tzinfo is None:
                last_modified = last_modified.replace(tzinfo=timezone.utc)

            if last_modified < cutoff:
                to_delete.append({'Key': key})

    if not to_delete:
        log("No expired S3 backups found.")
        return

    for i in range(0, len(to_delete), 1000):
        batch = to_delete[i:i + 1000]
        res = client.delete_objects(Bucket=bucket, Delete={'Objects': batch})
        for deleted in res.get('Deleted', []):
            log(f"Deleted old S3 backup: {deleted.get('Key')}")
        for err in res.get('Errors', []):
            log(f"Failed to delete S3 backup {err.get('Key')}: {err.get('Message')}")

def cleanup_local_backups(retention_days):
    if not os.path.exists(BACKUP_DIR):
        return
    
    log(f"Cleaning up local backups older than {retention_days} days...")
    cutoff = time.time() - (retention_days * 86400)
    for root, dirs, files in os.walk(BACKUP_DIR):
        for f in files:
            if f.endswith('.tar.gz') or f.endswith('.sql'):
                filepath = os.path.join(root, f)
                if os.stat(filepath).st_mtime < cutoff:
                    try:
                        os.remove(filepath)
                        log(f"Deleted old backup: {filepath}")
                    except Exception as e:
                        log(f"Failed to delete {filepath}: {e}")

def run_backup():
    settings = get_settings()
    if not settings:
        log("No backup settings found. Exiting.")
        return

    backup_mysql = bool(settings.get('backup_mysql', True))
    backup_files = bool(settings.get('backup_files', True))
    if not backup_mysql and not backup_files:
        log("Both MySQL and Website Files backup scopes are disabled. Nothing to back up.")
        return

    log(f"Backup scope -> MySQL={'ON' if backup_mysql else 'OFF'}, Files={'ON' if backup_files else 'OFF'}")

    # 1. Setup
    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    
    if not os.path.exists(TEMP_DIR):
        os.makedirs(TEMP_DIR, exist_ok=True)
        
    # 2. Dump MySQL databases individually
    if backup_mysql:
        mysql_pass = get_mysql_password()
        log("Starting MySQL dumps...")
        try:
            mysql_cmd = ['mysql', '-u', 'root', '-N', '-B', '-e', 'SHOW DATABASES;']
            if mysql_pass:
                mysql_cmd.insert(3, f'-p{mysql_pass}')
            result = subprocess.run(mysql_cmd, capture_output=True, text=True, check=True)
            databases = [db.strip() for db in result.stdout.split('\n') if db.strip() and db.strip() not in ('information_schema', 'performance_schema', 'mysql', 'sys')]
            
            mysql_temp_dir = os.path.join(TEMP_DIR, 'mysql')
            os.makedirs(mysql_temp_dir, exist_ok=True)
            
            for db in databases:
                dump_cmd = ['mysqldump', '-u', 'root', db]
                if mysql_pass:
                    dump_cmd.insert(3, f'-p{mysql_pass}')
                    
                temp_sql_file = os.path.join(mysql_temp_dir, f"{db}-{timestamp}.sql")
                with open(temp_sql_file, 'w') as sql_out:
                    subprocess.run(dump_cmd, stdout=sql_out, stderr=subprocess.PIPE, check=True)
                log(f"Dumped database: {db}")
        except Exception as e:
            log(f"MySQL backup failed: {e}")
    else:
        log("Skipping MySQL dumps (disabled in backup settings).")

    # 3. Create Tar Archives for each domain & shared user web roots
    if backup_files:
        log("Creating archives for each domain...")
        if os.path.exists('/var/www'):
            for domain in os.listdir('/var/www'):
                domain_path = os.path.join('/var/www', domain)
                if os.path.isdir(domain_path) and domain != 'html':
                    domain_temp_dir = os.path.join(TEMP_DIR, domain)
                    os.makedirs(domain_temp_dir, exist_ok=True)
                    
                    temp_tar_file = os.path.join(domain_temp_dir, f"{domain}-{timestamp}.tar.gz")
                    try:
                        with tarfile.open(temp_tar_file, "w:gz") as tar:
                            tar.add(domain_path, arcname=domain)
                        log(f"Archive created for domain: {domain}")
                    except Exception as e:
                        log(f"Archive creation failed for {domain}: {e}")

        # 3b. Create Tar Archives for shared user web roots (/home/<user>/public_html)
        if os.path.exists('/home'):
            for username in sorted(os.listdir('/home')):
                user_home = os.path.join('/home', username)
                if not os.path.isdir(user_home) or os.path.islink(user_home):
                    continue
                pub_html = os.path.join(user_home, 'public_html')
                if not os.path.isdir(pub_html) or os.path.islink(pub_html):
                    continue
                user_temp_dir = os.path.join(TEMP_DIR, 'accounts', username)
                os.makedirs(user_temp_dir, exist_ok=True)
                temp_tar_file = os.path.join(user_temp_dir, f"{username}-{timestamp}.tar.gz")
                try:
                    with tarfile.open(temp_tar_file, "w:gz") as tar:
                        tar.add(pub_html, arcname=os.path.join(username, 'public_html'))
                    log(f"Archive created for shared account: {username}")
                except Exception as e:
                    log(f"Archive creation failed for shared account {username}: {e}")
    else:
        log("Skipping website & account file archives (disabled in backup settings).")

    # 4. Storage Handling
    if settings.get('local_enabled', True):
        log("Saving to local /backup directory...")
        for root, dirs, files in os.walk(TEMP_DIR):
            for f in files:
                rel_dir = os.path.relpath(root, TEMP_DIR)
                dest_dir = os.path.join(BACKUP_DIR, rel_dir)
                os.makedirs(dest_dir, exist_ok=True)
                
                temp_file = os.path.join(root, f)
                final_local_path = os.path.join(dest_dir, f)
                shutil.copy2(temp_file, final_local_path)
                log(f"Local backup saved at {final_local_path}")
        
        # Cleanup old backups
        retention = int(settings.get('retention_days', 7))
        cleanup_local_backups(retention)

    if settings.get('ftp_enabled', False):
        proto = (settings.get('ftp_protocol') or 'ftp').strip().lower()
        log(f"Uploading to remote {proto.upper()} server...")
        try:
            remote_path = (settings.get('ftp_path') or '/').strip() or '/'
            if proto == 'sftp':
                batch_lines = [f"-mkdir {shlex.quote(remote_path)}"]
                created_dirs = set()
                for root, dirs, files in os.walk(TEMP_DIR):
                    rel_dir = os.path.relpath(root, TEMP_DIR).replace('\\', '/')
                    if rel_dir != '.':
                        acc = remote_path.rstrip('/')
                        for part in rel_dir.split('/'):
                            acc = f"{acc}/{part}"
                            if acc not in created_dirs:
                                batch_lines.append(f"-mkdir {shlex.quote(acc)}")
                                created_dirs.add(acc)
                    for f in files:
                        local_f = os.path.join(root, f)
                        remote_f = (
                            f"{remote_path.rstrip('/')}/{rel_dir}/{f}"
                            if rel_dir != '.'
                            else f"{remote_path.rstrip('/')}/{f}"
                        )
                        batch_lines.append(f"put {shlex.quote(local_f)} {shlex.quote(remote_f)}")
                ok_sftp, _, err_sftp = backup_mgr.sftp_run_batch(settings, batch_lines, timeout=3600)
                if not ok_sftp:
                    raise RuntimeError(err_sftp)
                log("SFTP upload completed successfully.")
            else:
                ftp, cfg = backup_mgr.open_ftp_client(settings)
                try:
                    for root, dirs, files in os.walk(TEMP_DIR):
                        for f in files:
                            rel_dir = os.path.relpath(root, TEMP_DIR).replace('\\', '/')
                            current_path = cfg['remote_path']
                            if not current_path.endswith('/'):
                                current_path += '/'
                            ftp.cwd(current_path)
                            if rel_dir != '.':
                                for part in rel_dir.split('/'):
                                    try:
                                        ftp.cwd(part)
                                    except Exception:
                                        ftp.mkd(part)
                                        ftp.cwd(part)
                            temp_file = os.path.join(root, f)
                            with open(temp_file, 'rb') as fp:
                                ftp.storbinary(f'STOR {f}', fp)
                finally:
                    try:
                        ftp.quit()
                    except Exception:
                        pass
                log(f"{proto.upper()} upload completed successfully.")
        except Exception as e:
            log(f"Remote {proto.upper()} upload failed: {e}")

    if settings.get('s3_enabled', False):
        log("Uploading to S3 / DigitalOcean Spaces...")
        if not boto3:
            log("Error: boto3 is not installed. Run 'pip install boto3' first.")
        else:
            try:
                endpoint = (settings.get('s3_endpoint') or '').strip() or None
                access_key = settings.get('s3_access_key')
                secret_key = settings.get('s3_secret_key')
                bucket = (settings.get('s3_bucket') or '').strip()
                region = (settings.get('s3_region') or '').strip() or None
                s3_prefix = normalize_s3_prefix(settings.get('s3_path', ''))
                
                session = boto3.session.Session()
                client = session.client('s3',
                                        region_name=region,
                                        endpoint_url=endpoint,
                                        aws_access_key_id=access_key,
                                        aws_secret_access_key=secret_key)
                
                for root, dirs, files in os.walk(TEMP_DIR):
                    for f in files:
                        rel_dir = os.path.relpath(root, TEMP_DIR).replace('\\', '/')
                        rel_key = f"{rel_dir}/{f}" if rel_dir != '.' else f
                        s3_key = f"{s3_prefix}/{rel_key}" if s3_prefix else rel_key
                        temp_file = os.path.join(root, f)
                        client.upload_file(temp_file, bucket, s3_key)
                log("S3 upload completed successfully.")

                s3_ret_raw = settings.get('s3_retention_days')
                if s3_ret_raw in (None, ''):
                    s3_retention = int(settings.get('retention_days', 7) or 7)
                else:
                    s3_retention = int(s3_ret_raw)
                if s3_retention > 0:
                    cleanup_s3_backups(client, bucket, s3_prefix, s3_retention)
            except Exception as e:
                log(f"S3 upload failed: {e}")

    # 5. Final Cleanup
    log("Cleaning up temporary files...")
    try:
        shutil.rmtree(TEMP_DIR)
    except Exception as e:
        log(f"Cleanup failed: {e}")
        
    log("Backup process finished.")

if __name__ == "__main__":
    run_backup()
