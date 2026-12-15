"""Backup configuration, scheduling, and local backup management."""

import os
import json
import shutil
import subprocess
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
        "local_enabled": True,
        "ftp_enabled": False,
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

def get_local_backups():
    """Returns a list of backups in the /backup directory."""
    if not os.path.exists(BACKUP_DIR):
        return []
        
    backups = []
    for root, dirs, files in os.walk(BACKUP_DIR):
        for f in files:
            if f.endswith('.tar.gz') or f.endswith('.sql'):
                filepath = os.path.join(root, f)
                rel_path = os.path.relpath(filepath, BACKUP_DIR)
                stat = os.stat(filepath)
                backups.append({
                    'filename': rel_path,
                    'path': filepath,
                    'size_mb': round(stat.st_size / (1024 * 1024), 2),
                    'date': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
                })
            
    # Sort newest first
    backups.sort(key=lambda x: x['date'], reverse=True)
    return backups

def delete_local_backup(filename):
    """Deletes a local backup file safely."""
    # Prevent directory traversal outside BACKUP_DIR
    safe_rel_path = os.path.normpath(filename.lstrip('/'))
    filepath = os.path.join(BACKUP_DIR, safe_rel_path)
    
    if not filepath.startswith(os.path.normpath(BACKUP_DIR) + os.sep):
        return False, "Invalid backup path."
    
    if os.path.exists(filepath):
        try:
            os.remove(filepath)
            return True, f"Backup {safe_rel_path} deleted."
        except Exception as e:
            return False, f"Error deleting backup: {str(e)}"
    return False, "Backup not found."
