from flask import Blueprint, render_template, request, jsonify, redirect, url_for, session
from auth import login_required
import psutil
import os
import json
import subprocess
import threading
import time
import re
from datetime import datetime
import platform
import socket

dashboard_bp = Blueprint('dashboard', __name__)

# --- Global Cache for Dashboard Speed ---
DASHBOARD_CACHE = {
    'traffic': [],
    'security_events': [],
    'public_ip': "Unknown",
    'cpu_model': "Unknown",
    'cpanel_update': None,
    'os_update': None,
    'user_disk_usage': [],
    'last_ip_update': 0,
    'last_traffic_update': 0,
    'last_security_update': 0,
    'last_update_check': 0,
    'last_os_update_check': 0,
    'last_user_disk_update': 0,
}


def _format_bytes_human(num_bytes):
    b = float(num_bytes or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if b < 1024.0 or unit == 'TB':
            if unit == 'B':
                return f"{int(b)} B"
            return f"{b:.2f} {unit}" if unit in ('GB', 'TB') else f"{b:.1f} {unit}"
        b /= 1024.0
    return "0 B"


def _format_compact_duration(seconds):
    sec = int(seconds or 0)
    if sec >= 86400:
        return f"{sec / 86400.0:.1f}d"
    if sec >= 3600:
        return f"{sec / 3600.0:.1f}h"
    if sec >= 60:
        return f"{sec // 60}m"
    return f"{sec}s"


def get_cpanel_update_summary():
    try:
        from updater_mgr import get_version_info
        info = get_version_info()
        info['checked_at'] = datetime.now().strftime('%Y-%m-%d %H:%M')
        return info
    except Exception:
        return {
            'local': 'Unknown',
            'remote': 'Unknown',
            'update_available': False,
            'branch': 'main',
            'default_branch': 'main',
            'checked_at': datetime.now().strftime('%Y-%m-%d %H:%M'),
        }


def get_os_update_summary_cached(refresh=False, run_apt_update=False):
    try:
        from os_updates_mgr import get_os_updates_summary
        return get_os_updates_summary(refresh=refresh, run_apt_update=run_apt_update)
    except Exception:
        return {
            'supported': True,
            'update_available': False,
            'total_count': 0,
            'security_count': 0,
            'kernel_count': 0,
            'runtime_count': 0,
            'system_count': 0,
            'checked_at': 'Never',
            'reboot_required': False,
            'os_name': 'Linux',
            'kernel': platform.release(),
        }


def get_resource_counts():
    """Return live admin resource counts across accounts, sites, apps, databases, and FTP."""
    counts = {
        'users': 0,
        'domains': 0,
        'nextjs_apps': 0,
        'docker_apps': 0,
        'mysql_dbs': 0,
        'mongodb_dbs': 0,
        'ftp_accounts': 0,
    }
    try:
        from hosting_mgr import get_users
        counts['users'] = len(get_users() or {})
    except Exception:
        pass
    try:
        from domains_mgr import get_virtual_hosts
        counts['domains'] = len(get_virtual_hosts('admin') or [])
    except Exception:
        pass
    try:
        from nextjs_mgr import get_nextjs_apps
        counts['nextjs_apps'] = len(get_nextjs_apps('admin') or [])
    except Exception:
        pass
    try:
        from docker_mgr import get_docker_apps
        counts['docker_apps'] = len(get_docker_apps('admin') or [])
    except Exception:
        pass
    try:
        from database_mgr import get_databases as get_mysql_databases
        counts['mysql_dbs'] = len(get_mysql_databases() or [])
    except Exception:
        pass
    try:
        from mongodb_mgr import get_databases as get_mongo_databases
        counts['mongodb_dbs'] = len(get_mongo_databases('admin') or [])
    except Exception:
        pass
    try:
        from ftp_mgr import get_ftp_users
        counts['ftp_accounts'] = len(get_ftp_users() or [])
    except Exception:
        pass
    return counts


def get_backup_summary():
    summary = {
        'enabled': False,
        'schedule': 'Disabled',
        'targets': [],
        'last_backup': 'Never',
    }
    try:
        from backup_mgr import BACKUP_LOG_FILE, get_backup_settings, get_local_backups
        settings = get_backup_settings()
        sched = (settings.get('schedule') or '').strip()
        summary['enabled'] = bool(sched)
        summary['schedule'] = sched or 'Disabled'
        targets = []
        if settings.get('local_enabled'):
            targets.append('Local')
        if settings.get('ftp_enabled'):
            targets.append('FTP')
        if settings.get('s3_enabled'):
            targets.append('S3')
        summary['targets'] = targets

        latest_ts = 0.0
        for b in get_local_backups() or []:
            fpath = os.path.join('/backup', b.get('name', ''))
            if os.path.isfile(fpath):
                latest_ts = max(latest_ts, os.path.getmtime(fpath))
        if os.path.isfile(BACKUP_LOG_FILE):
            try:
                with open(BACKUP_LOG_FILE, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f.readlines()[-200:]:
                        if 'completed' in line.lower() or 'backup finished' in line.lower() or 'uploading' in line.lower():
                            m = re.match(r'^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]', line)
                            if m:
                                try:
                                    dt = datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')
                                    latest_ts = max(latest_ts, dt.timestamp())
                                except ValueError:
                                    pass
            except OSError:
                pass
        if latest_ts > 0:
            summary['last_backup'] = datetime.fromtimestamp(latest_ts).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        pass
    return summary


def get_autossl_summary():
    try:
        from cron_mgr import get_raw_crontab
        for line in get_raw_crontab():
            s = line.strip()
            if s and not s.startswith('#') and 'certbot' in s and 'renew' in s:
                return {'enabled': True, 'method': 'Root Crontab', 'detail': s}
    except Exception:
        pass

    if os.path.isfile('/etc/cron.d/certbot'):
        try:
            with open('/etc/cron.d/certbot', 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith('#') and 'certbot' in s:
                        return {'enabled': True, 'method': '/etc/cron.d/certbot', 'detail': 'Scheduled'}
        except OSError:
            pass

    for unit in ('snap.certbot.renew.timer', 'certbot.timer'):
        try:
            res = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip() == 'active':
                return {'enabled': True, 'method': f'Systemd ({unit})', 'detail': 'Active'}
        except Exception:
            pass

    return {'enabled': False, 'method': 'Not configured', 'detail': 'Disabled'}


def get_network_bandwidth_info():
    """Return active primary NIC name, RX bytes, TX bytes, and formatted values."""
    nic_name = None
    try:
        res = subprocess.run(['ip', '-4', 'route', 'show', 'default'], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            m = re.search(r'\bdev\s+(\S+)', res.stdout)
            if m:
                nic_name = m.group(1)
    except Exception:
        pass

    per_nic = psutil.net_io_counters(pernic=True) or {}
    if not nic_name or nic_name not in per_nic:
        candidates = [(k, v) for k, v in per_nic.items() if k != 'lo' and not k.startswith(('veth', 'br-', 'docker'))]
        if not candidates:
            candidates = [(k, v) for k, v in per_nic.items() if k != 'lo']
        if candidates:
            candidates.sort(key=lambda kv: kv[1].bytes_recv + kv[1].bytes_sent, reverse=True)
            nic_name = candidates[0][0]

    if nic_name and nic_name in per_nic:
        c = per_nic[nic_name]
        return {
            'interface': nic_name,
            'rx_bytes': c.bytes_recv,
            'tx_bytes': c.bytes_sent,
            'rx_human': _format_bytes_human(c.bytes_recv),
            'tx_human': _format_bytes_human(c.bytes_sent),
        }
    return {
        'interface': 'N/A',
        'rx_bytes': 0,
        'tx_bytes': 0,
        'rx_human': '0 B',
        'tx_human': '0 B',
    }


def get_mysql_server_info():
    """Return live MySQL/MariaDB server metrics (connections, slow queries, QPS, uptime)."""
    info = {
        'online': False,
        'connections': 0,
        'max_connections': 0,
        'slow_queries': 0,
        'queries_per_sec': 0.0,
        'uptime_human': '0s',
    }
    try:
        from database_mgr import get_mysql_connection
        conn = get_mysql_connection()
        if not conn:
            return info
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SHOW GLOBAL STATUS WHERE Variable_name IN "
                    "('Threads_connected', 'Slow_queries', 'Queries', 'Uptime')"
                )
                status_map = {r['Variable_name']: r['Value'] for r in cur.fetchall()}
                cur.execute("SHOW GLOBAL VARIABLES LIKE 'max_connections'")
                max_row = cur.fetchone()
            uptime_sec = int(status_map.get('Uptime', 0) or 0)
            queries = int(status_map.get('Queries', 0) or 0)
            info['online'] = True
            info['connections'] = int(status_map.get('Threads_connected', 0) or 0)
            info['max_connections'] = int(max_row['Value']) if max_row and max_row.get('Value') else 0
            info['slow_queries'] = int(status_map.get('Slow_queries', 0) or 0)
            info['queries_per_sec'] = round(queries / uptime_sec, 3) if uptime_sec > 0 else 0.0
            info['uptime_human'] = _format_compact_duration(uptime_sec)
        finally:
            conn.close()
    except Exception:
        pass
    return info


def get_disk_partitions_info():
    """Return filesystem mount usage rows similar to `df -h` (excluding squashfs snap loops)."""
    rows = []
    try:
        res = subprocess.run(['df', '-B1', '-T', '-P'], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 7:
                    continue
                fs, fstype, total_b, used_b, avail_b, pct_str, mount = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
                if fstype == 'squashfs' or mount.startswith('/snap/'):
                    continue
                try:
                    total_i = int(total_b)
                    used_i = int(used_b)
                    avail_i = int(avail_b)
                    pct_i = int(pct_str.rstrip('%')) if pct_str.endswith('%') else (int(round((used_i / total_i) * 100)) if total_i else 0)
                except ValueError:
                    continue
                rows.append({
                    'filesystem': fs,
                    'fstype': fstype,
                    'mount': mount,
                    'percent': pct_i,
                    'used_human': _format_bytes_human(used_i),
                    'free_human': _format_bytes_human(avail_i),
                    'size_human': _format_bytes_human(total_i),
                })
    except Exception:
        pass
    return rows


def get_user_disk_usage():
    """Return disk usage per shared hosting user under /home/<username>."""
    results = []
    try:
        from hosting_mgr import get_users
        import isolation_mgr
        try:
            import quota_mgr
        except Exception:
            quota_mgr = None
        users = get_users()
        root_total_b = max(psutil.disk_usage('/').total, 1)
        for uname, udata in sorted(users.items()):
            home_dir = f"/home/{uname}"
            used_bytes = 0
            if os.path.isdir(home_dir):
                try:
                    du = subprocess.run(['du', '-sb', home_dir], capture_output=True, text=True, timeout=3)
                    if du.returncode == 0 and du.stdout.strip():
                        used_bytes = int(du.stdout.strip().split()[0])
                except Exception:
                    pass
            q_rec = quota_mgr.get_user_quota_record(uname) if quota_mgr else {}
            results.append({
                'username': uname,
                'plan': udata.get('plan') or 'Standard',
                'main_domain': udata.get('main_domain') or '',
                'home_dir': home_dir,
                'used_bytes': used_bytes,
                'used_human': _format_bytes_human(used_bytes),
                'percent_of_disk': round((used_bytes / root_total_b) * 100.0, 2),
                'inodes_used': quota_mgr.get_dir_inode_count(home_dir) if quota_mgr else 0,
                'disk_hard_mb': q_rec.get('disk_hard_mb', 0),
                'inode_hard': q_rec.get('inode_hard', 0),
                'domains_count': len(udata.get('domains') or []) + len(udata.get('nextjs_apps') or []) + len(udata.get('docker_apps') or []),
                'databases_count': len(udata.get('databases') or []),
                'isolated': isolation_mgr.is_user_isolated(uname),
            })
        results.sort(key=lambda r: r['used_bytes'], reverse=True)
    except Exception:
        pass
    return results

def get_cpu_model():
    try:
        if os.path.exists('/proc/cpuinfo'):
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if 'model name' in line:
                        return line.split(':')[1].strip()
    except: pass
    return platform.processor() or "Generic Processor"

def get_dashboard_traffic():
    """Heavy function to calculate traffic for all domains."""
    from nextjs_mgr import get_nextjs_apps
    from docker_mgr import get_docker_apps
    from domains_mgr import get_virtual_hosts
    
    traffic_stats = []
    all_domains = set()
    try:
        for host in get_virtual_hosts('admin', None): all_domains.add(host['domain'])
        for app in get_nextjs_apps('admin', None): all_domains.add(app['domain'])
        for app in get_docker_apps('admin', None): all_domains.add(app['domain'])
    except: pass

    for domain in all_domains:
        domain_lower = domain.lower()
        log_candidates = [
            f"/var/log/nginx/{domain_lower}_access.log",
            f"/var/log/apache2/{domain_lower}_access.log",
            f"/var/log/nginx/{domain_lower}.access.log",
            f"/var/log/apache2/{domain_lower}.access.log"
        ]
        
        traffic_item = None
        for log_file in log_candidates:
            if os.path.exists(log_file):
                try:
                    cmd = ['/usr/bin/goaccess', log_file, '--log-format=COMBINED', '--no-global-config', '-o', 'json']
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    if res.returncode == 0:
                        data = json.loads(res.stdout)
                        gen = data.get('general', {})
                        traffic_item = {'domain': domain, 'hits': gen.get('total_requests', 0), 'bandwidth': gen.get('bandwidth', 0), 'visitors': gen.get('unique_visitors', 0)}
                        if traffic_item['hits'] > 0: break
                except: pass
        if not traffic_item:
            traffic_item = {'domain': domain, 'hits': 0, 'bandwidth': 0, 'visitors': 0}
        traffic_stats.append(traffic_item)
    return sorted(traffic_stats, key=lambda x: x['bandwidth'], reverse=True)

def get_dashboard_security():
    all_events = []
    auth_logs = [('/var/log/auth.log', 'sshd'), ('/var/log/secure', 'sshd'), ('/var/log/cpanel_auth.log', 'cpanel_auth')]
    
    for log_path, tag in auth_logs:
        if os.path.exists(log_path):
            try:
                res = subprocess.run(['tail', '-n', '50', log_path], capture_output=True, text=True, timeout=5)
                for line in res.stdout.strip().split('\n'):
                    if not line: continue
                    if (tag == 'sshd' and any(x in line for x in ['Accepted', 'Failed', 'Invalid'])) or \
                       (tag == 'cpanel_auth' and 'Failed login attempt' in line):
                        
                        time_str = "Unknown"
                        iso_match = re.search(r'^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})', line)
                        if iso_match:
                            try:
                                dt = datetime.strptime(f"{iso_match.group(1)} {iso_match.group(2)}", '%Y-%m-%d %H:%M:%S')
                                time_str = dt.strftime('%b %d %H:%M:%S')
                            except: time_str = f"{iso_match.group(1)} {iso_match.group(2)}"
                        else:
                            syslog_match = re.match(r'^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})', line)
                            if syslog_match:
                                time_str = syslog_match.group(1)
                            else:
                                time_str = " ".join(line.split()[:3])

                        m = re.search(r'sshd\[\d+\]: (.*)', line)
                        if not m and 'cpanel_auth' in tag:
                            m = re.search(r'cpanel_auth: (.*)', line)
                        msg = m.group(1) if m else line
                        
                        all_events.append({'time': time_str, 'msg': msg})
            except: pass
    return sorted(all_events, key=lambda x: x['time'], reverse=True)[:10]

def dashboard_background_worker():
    DASHBOARD_CACHE['cpu_model'] = get_cpu_model()
    
    while True:
        try:
            if time.time() - DASHBOARD_CACHE['last_ip_update'] > 86400:
                try:
                    import urllib.request
                    DASHBOARD_CACHE['public_ip'] = urllib.request.urlopen('https://ident.me', timeout=5).read().decode('utf-8').strip()
                    DASHBOARD_CACHE['last_ip_update'] = time.time()
                except: pass

            if time.time() - DASHBOARD_CACHE['last_traffic_update'] > 600:
                DASHBOARD_CACHE['traffic'] = get_dashboard_traffic()
                DASHBOARD_CACHE['last_traffic_update'] = time.time()

            if time.time() - DASHBOARD_CACHE['last_security_update'] > 120:
                DASHBOARD_CACHE['security_events'] = get_dashboard_security()
                DASHBOARD_CACHE['last_security_update'] = time.time()

            if time.time() - DASHBOARD_CACHE['last_update_check'] > 900:
                DASHBOARD_CACHE['cpanel_update'] = get_cpanel_update_summary()
                DASHBOARD_CACHE['last_update_check'] = time.time()

            if time.time() - DASHBOARD_CACHE['last_os_update_check'] > 900:
                DASHBOARD_CACHE['os_update'] = get_os_update_summary_cached(refresh=True, run_apt_update=False)
                DASHBOARD_CACHE['last_os_update_check'] = time.time()

            if time.time() - DASHBOARD_CACHE['last_user_disk_update'] > 60:
                DASHBOARD_CACHE['user_disk_usage'] = get_user_disk_usage()
                DASHBOARD_CACHE['last_user_disk_update'] = time.time()
                
        except Exception as e:
            print(f"Background worker error: {e}")
        time.sleep(30)

# Start background thread immediately when blueprint is loaded
threading.Thread(target=dashboard_background_worker, daemon=True).start()

@dashboard_bp.route('/')
def index():
    if not session.get('logged_in'):
        return redirect(url_for('auth.login'))
    return redirect(url_for('dashboard.dashboard'))

@dashboard_bp.route('/dashboard')
@login_required
def dashboard():
    cpu_usage = psutil.cpu_percent(interval=None)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    stats = {
        'cpu': cpu_usage,
        'ram_total': round(ram.total / (1024**3), 2),
        'ram_used': round(ram.used / (1024**3), 2),
        'ram_percent': ram.percent,
        'disk_total': round(disk.total / (1024**3), 2),
        'disk_used': round(disk.used / (1024**3), 2),
        'disk_percent': disk.percent,
        'user_ip': request.headers.get('CF-Connecting-IP') or \
                   request.headers.get('X-Real-IP') or \
                   request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip() or "Unknown"
    }
    
    hostname = platform.node()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip_address = s.getsockname()[0]
        s.close()
    except: ip_address = "Unknown"
        
    boot_time = datetime.fromtimestamp(psutil.boot_time())
    uptime_delta = datetime.now() - boot_time
    uptime_str = f"{uptime_delta.days}d {uptime_delta.seconds // 3600}h {(uptime_delta.seconds % 3600) // 60}m"

    public_ip = DASHBOARD_CACHE.get('public_ip', 'Unknown')
    traffic_stats = DASHBOARD_CACHE.get('traffic', [])
    
    # Filter traffic stats if not admin
    if session.get('role') != 'admin':
        from nextjs_mgr import get_nextjs_apps
        from docker_mgr import get_docker_apps
        from domains_mgr import get_virtual_hosts
        user_domains = set()
        for app in get_nextjs_apps(session.get('role'), session.get('username')): user_domains.add(app['domain'])
        for app in get_docker_apps(session.get('role'), session.get('username')): user_domains.add(app['domain'])
        for host in get_virtual_hosts(session.get('role'), session.get('username')): user_domains.add(host['domain'])
        traffic_stats = [t for t in traffic_stats if t['domain'] in user_domains]

    ssh_logins = DASHBOARD_CACHE.get('security_events', []) if session.get('role') == 'admin' else []

    ports = []
    if session.get('role') == 'admin':
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN': ports.append(conn.laddr.port)
            ports = sorted(list(set(ports)))
        except: pass

    user_summary = None
    if session.get('role') != 'admin':
        username = session.get('username')
        udata = {}
        limits = {}
        isolated = False
        home_disk_mb = None
        try:
            from hosting_mgr import get_user_data, get_user_plan_limits, MAIN_DOMAIN_TYPE_LABELS
            udata = get_user_data(username) or {}
            limits = get_user_plan_limits(username) or {}
        except Exception:
            MAIN_DOMAIN_TYPE_LABELS = {'domains': 'PHP / HTML', 'nextjs_apps': 'Next.js', 'docker_apps': 'Docker'}

        try:
            import isolation_mgr
            isolated = isolation_mgr.is_user_isolated(username)
        except Exception:
            pass

        home_dir = f"/home/{username}" if username else ""
        if home_dir and os.path.isdir(home_dir):
            try:
                du_res = subprocess.run(['du', '-sm', home_dir], capture_output=True, text=True, timeout=2)
                if du_res.returncode == 0 and du_res.stdout.strip():
                    home_disk_mb = int(du_res.stdout.strip().split()[0])
            except Exception:
                pass

        mtype = udata.get('main_domain_type') or 'domains'
        user_summary = {
            'username': username,
            'plan': udata.get('plan') or 'Standard',
            'main_domain': udata.get('main_domain') or '',
            'main_domain_type': mtype,
            'main_domain_type_label': MAIN_DOMAIN_TYPE_LABELS.get(mtype, 'PHP / HTML'),
            'home_dir': home_dir,
            'home_disk_mb': home_disk_mb,
            'isolated': isolated,
            'counts': {
                'domains': len(udata.get('domains') or []),
                'databases': len(udata.get('databases') or []),
                'mongodb': len(udata.get('mongodb') or []),
                'nextjs_apps': len(udata.get('nextjs_apps') or []),
                'docker_apps': len(udata.get('docker_apps') or []),
            },
            'limits': {
                'max_domains': limits.get('max_domains', 0),
                'max_databases': limits.get('max_databases', 0),
                'max_mongodb': limits.get('max_mongodb', 0),
                'max_nextjs': limits.get('max_nextjs', 0),
                'max_docker': limits.get('max_docker', 0),
                'cpu_quota_percent': limits.get('cpu_quota_percent', 100),
                'memory_max_mb': limits.get('memory_max_mb', 1024),
                'tasks_max': limits.get('tasks_max', 128),
            },
        }

    server_info = {
        'hostname': hostname,
        'ip_address': ip_address,
        'public_ip': public_ip,
        'processor': DASHBOARD_CACHE.get('cpu_model', 'Unknown'),
        'cpu_cores': psutil.cpu_count(logical=True),
        'cpu_freq': f"{psutil.cpu_freq().current:.0f} MHz" if psutil.cpu_freq() else "N/A",
        'os': "Linux",
        'kernel': platform.release(),
        'platform': f"{platform.machine()} {platform.system()}",
        'uptime': uptime_str,
        'server_time': datetime.now().strftime("%a %b %d %H:%M:%S"),
        'listening_ports': ports,
        'ssh_logins': ssh_logins,
        'last_backup': "Check Backups Page"
    }

    admin_overview = None
    if session.get('role') == 'admin':
        cpanel_upd = DASHBOARD_CACHE.get('cpanel_update')
        if cpanel_upd is None:
            cpanel_upd = get_cpanel_update_summary()
            DASHBOARD_CACHE['cpanel_update'] = cpanel_upd
            DASHBOARD_CACHE['last_update_check'] = time.time()

        os_upd = DASHBOARD_CACHE.get('os_update')
        if os_upd is None:
            os_upd = get_os_update_summary_cached(refresh=False, run_apt_update=False)
            DASHBOARD_CACHE['os_update'] = os_upd
            DASHBOARD_CACHE['last_os_update_check'] = time.time()

        user_disks = DASHBOARD_CACHE.get('user_disk_usage')
        if not user_disks and not DASHBOARD_CACHE.get('last_user_disk_update'):
            user_disks = get_user_disk_usage()
            DASHBOARD_CACHE['user_disk_usage'] = user_disks
            DASHBOARD_CACHE['last_user_disk_update'] = time.time()

        admin_overview = {
            'resource_counts': get_resource_counts(),
            'cpanel_update': cpanel_upd,
            'os_update': os_upd,
            'backup': get_backup_summary(),
            'autossl': get_autossl_summary(),
            'network': get_network_bandwidth_info(),
            'mysql': get_mysql_server_info(),
            'disk_partitions': get_disk_partitions_info(),
            'user_disks': user_disks or [],
        }

    return render_template(
        'dashboard.html',
        server_info=server_info,
        stats=stats,
        traffic_stats=traffic_stats,
        user_summary=user_summary,
        admin_overview=admin_overview,
    )

@dashboard_bp.route('/traffic')
@login_required
def traffic_monitor():
    traffic_stats = []
    from nextjs_mgr import get_nextjs_apps
    from docker_mgr import get_docker_apps
    from domains_mgr import get_virtual_hosts
    
    def get_domain_traffic_helper(domain, log_file):
        if not os.path.exists(log_file): return None
        try:
            goaccess_path = '/usr/bin/goaccess'
            if not os.path.exists(goaccess_path): goaccess_path = 'goaccess'
            
            cmd = [goaccess_path, log_file, '--log-format=COMBINED', '--no-global-config', '-o', 'json']
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                cmd = [goaccess_path, log_file, '--log-format=VCOMMON', '--no-global-config', '-o', 'json']
                res = subprocess.run(cmd, capture_output=True, text=True)
            
            if res.returncode == 0:
                data = json.loads(res.stdout)
                general = data.get('general', {})
                return {
                    'domain': domain,
                    'hits': general.get('total_requests', 0),
                    'bandwidth': general.get('bandwidth', 0),
                    'visitors': general.get('unique_visitors', 0)
                }
        except: pass
        return None

    role = session.get('role')
    username = session.get('username')
    
    all_domains = set()
    for app in get_nextjs_apps(role, username): all_domains.add(app['domain'])
    for app in get_docker_apps(role, username): all_domains.add(app['domain'])
    for host in get_virtual_hosts(role, username): all_domains.add(host['domain'])

    for domain in all_domains:
        domain_lower = domain.lower()
        log_candidates = [
            f"/var/log/nginx/{domain_lower}_access.log",
            f"/var/log/apache2/{domain_lower}_access.log",
            f"/var/log/nginx/{domain_lower}.access.log",
            f"/var/log/apache2/{domain_lower}.access.log"
        ]
        found = False
        for log_file in log_candidates:
            if os.path.exists(log_file):
                stats = get_domain_traffic_helper(domain, log_file)
                if stats:
                    traffic_stats.append(stats)
                    found = True
                    break
        
        if not found:
            traffic_stats.append({
                'domain': domain,
                'hits': 0,
                'bandwidth': 0,
                'visitors': 0
            })

    traffic_stats = sorted(traffic_stats, key=lambda x: x['bandwidth'], reverse=True)
    return render_template('traffic.html', traffic_stats=traffic_stats)

@dashboard_bp.route('/traffic/report/<domain>')
@login_required
def traffic_report(domain):
    start_date = request.args.get('start')
    end_date = request.args.get('end')
    
    domain_lower = domain.lower()
    log_candidates = [
        f"/var/log/nginx/{domain_lower}_access.log",
        f"/var/log/apache2/{domain_lower}_access.log",
        f"/var/log/nginx/{domain_lower}.access.log",
        f"/var/log/apache2/{domain_lower}.access.log",
        f"/var/log/nginx/{domain}_access.log",
        f"/var/log/apache2/{domain}_access.log"
    ]
    source_file = next((p for p in log_candidates if os.path.exists(p)), None)
    
    if not source_file:
        return f"Log file not found for {domain}.", 404
        
    try:
        goaccess_path = '/usr/bin/goaccess'
        if not os.path.exists(goaccess_path): goaccess_path = 'goaccess'
        
        def get_report(source_file, log_fmt):
            if start_date and end_date:
                import glob
                try:
                    s_dt = datetime.strptime(start_date, '%Y-%m-%d')
                    e_dt = datetime.strptime(end_date, '%Y-%m-%d')
                    
                    months = ["", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
                    patterns = []
                    curr = s_dt
                    from datetime import timedelta
                    while curr <= e_dt:
                        patterns.append(f"{curr.day:02d}/{months[curr.month]}/{curr.year}")
                        curr += timedelta(days=1)
                    
                    if not patterns: return None, "Invalid date range"
                    
                    all_logs = glob.glob(f"{source_file}*")
                    log_files = []
                    
                    start_ts = s_dt.timestamp() - 86400
                    for f in all_logs:
                        try:
                            if os.path.getmtime(f) >= start_ts:
                                log_files.append(f)
                        except OSError:
                            pass
                            
                    if not log_files:
                        return None, f"No logs modified on or after {start_date}."

                    if s_dt == e_dt:
                        grep_cmd = ['zgrep', '-hi', patterns[0]] + log_files
                    else:
                        regex_pattern = "|".join(patterns)
                        grep_cmd = ['zgrep', '-hiE', regex_pattern] + log_files
                        
                    go_cmd = [goaccess_path, '-', f'--log-format={log_fmt}', '--no-global-config', '-o', 'html']
                    
                    p1 = subprocess.Popen(grep_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    res = subprocess.run(go_cmd, stdin=p1.stdout, capture_output=True)
                    p1.stdout.close()
                    p1.wait()
                    
                    if res.returncode != 0:
                        err_out = res.stderr.decode('utf-8', errors='ignore')
                        if "Parsed 0 lines" in err_out or "No input" in err_out or p1.returncode != 0:
                            return None, f"No traffic data found for the period {start_date} to {end_date}."
                            
                    return res, None
                except Exception as e:
                    return None, str(e)
            else:
                go_cmd = [goaccess_path, source_file, f'--log-format={log_fmt}', '--no-global-config', '-o', 'html']
                res = subprocess.run(go_cmd, capture_output=True)
                return res, None

        res, err = get_report(source_file, 'COMBINED')
        if res and res.returncode != 0:
            res, err = get_report(source_file, 'VCOMMON')

        if res and res.returncode == 0:
            from flask import make_response
            response = make_response(res.stdout)
            response.headers['Content-Type'] = 'text/html'
            return response
        else:
            error_msg = err if err else (res.stderr.decode('utf-8', errors='ignore') if res else "Unknown error")
            return f"GoAccess Error: {error_msg}", 500
    except Exception as e:
        return f"System Error: {str(e)}", 500

@dashboard_bp.route('/api/sysinfo')
@login_required
def api_sysinfo():
    load1, load5, load15 = os.getloadavg()
    processes = []
    if session.get('role') == 'admin':
        res = subprocess.run(['ps', 'aux', '--sort=-%cpu'], capture_output=True, text=True)
        lines = res.stdout.strip().split('\n')
        for line in lines[1:11]:
            parts = line.split(None, 10)
            if len(parts) == 11:
                cmd = parts[10]
                if len(cmd) > 50: cmd = cmd[:47] + '...'
                processes.append({
                    'user': parts[0],
                    'pid': parts[1],
                    'cpu': parts[2],
                    'mem': parts[3],
                    'name': cmd
                })
            
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    payload = {
        'cpu_percent': cpu_percent,
        'ram': {'used': round(mem.used / (1024**3), 2), 'total': round(mem.total / (1024**3), 2), 'percent': mem.percent},
        'disk': {'used': round(disk.used / (1024**3), 2), 'total': round(disk.total / (1024**3), 2), 'percent': disk.percent},
        'load': [round(load1, 2), round(load5, 2), round(load15, 2)],
        'processes': processes
    }
    if session.get('role') == 'admin':
        payload['network'] = get_network_bandwidth_info()
        payload['mysql'] = get_mysql_server_info()
    return jsonify(payload)


@dashboard_bp.route('/api/dashboard/refresh-metrics', methods=['POST'])
@login_required
def api_dashboard_refresh_metrics():
    if session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Admin access required.'}), 403
    target = (request.form.get('target') or (request.json or {}).get('target') or 'all').strip()
    data = {}
    if target in ('all', 'update'):
        upd = get_cpanel_update_summary()
        DASHBOARD_CACHE['cpanel_update'] = upd
        DASHBOARD_CACHE['last_update_check'] = time.time()
        data['cpanel_update'] = upd
    if target in ('all', 'os_update'):
        os_upd = get_os_update_summary_cached(refresh=True, run_apt_update=(target == 'os_update'))
        DASHBOARD_CACHE['os_update'] = os_upd
        DASHBOARD_CACHE['last_os_update_check'] = time.time()
        data['os_update'] = os_upd
    if target in ('all', 'user_disk'):
        ud = get_user_disk_usage()
        DASHBOARD_CACHE['user_disk_usage'] = ud
        DASHBOARD_CACHE['last_user_disk_update'] = time.time()
        data['user_disks'] = ud
    return jsonify({'success': True, 'data': data})

@dashboard_bp.route('/api/services')
@login_required
def api_services():
    from modsec_mgr import get_modsec_status
    from php_mgr import get_installed_php_versions

    php_fpm_entries = [
        {'id': v['fpm_service'], 'name': f"PHP {v['version']} FPM"}
        for v in get_installed_php_versions()
        if v.get('has_fpm')
    ]
    if not php_fpm_entries:
        res = subprocess.run("systemctl list-units --type=service --all | grep -m1 -oE 'php[0-9.]+-fpm\\.service'", shell=True, capture_output=True, text=True)
        php_fpm_id = res.stdout.strip().replace('.service', '') or 'php-fpm'
        php_fpm_entries = [{'id': php_fpm_id, 'name': 'PHP-FPM'}]

    from dns_mgr import get_bind9_service_name, get_bind9_status
    bind_svc_id = get_bind9_service_name()

    services = [
        {'id': 'apache2', 'name': 'Apache Engine'},
        {'id': 'nginx', 'name': 'Nginx Engine'},
        *php_fpm_entries,
        {'id': 'mariadb', 'name': 'MySQL / MariaDB'},
        {'id': 'mongod', 'name': 'MongoDB'},
        {'id': 'mongo-express', 'name': 'Mongo Express'},
        {'id': bind_svc_id, 'name': 'BIND9 DNS'},
        {'id': 'csf', 'name': 'CSF Firewall'},
        {'id': 'cpanel', 'name': 'cPanel Platform'},
    ]

    from mongodb_mgr import get_mongo_express_status
    for srv in services:
        sys_id = srv['id']
        if sys_id == 'mongo-express':
            me = get_mongo_express_status()
            srv['status'] = 'active' if me == 'active' else ('not_installed' if me == 'not_installed' else 'inactive')
            continue
        if sys_id == bind_svc_id:
            dns_st = get_bind9_status()
            srv['status'] = dns_st if dns_st in ['active', 'inactive', 'failed', 'not_installed'] else 'inactive'
            continue
        chk = subprocess.run(['systemctl', 'is-active', sys_id], capture_output=True, text=True)
        status = chk.stdout.strip()
        srv['status'] = status if status in ['active', 'inactive', 'failed'] else 'not_installed'

    try:
        from modsec_mgr import check_modsec_installed
        modsec_status = get_modsec_status()
        modsec_installed = check_modsec_installed()
        apache_active = any(s['id'] == 'apache2' and s['status'] == 'active' for s in services)
        if not modsec_installed:
            modsec_state = 'not_installed'
        elif modsec_status == 'Off':
            modsec_state = 'inactive'
        elif apache_active:
            modsec_state = 'active'
        else:
            modsec_state = 'inactive'
    except Exception:
        modsec_state = 'unknown'

    services.append({'id': 'modsec', 'name': 'ModSecurity', 'status': modsec_state})
    return jsonify({'services': services})

@dashboard_bp.route('/api/services/restart', methods=['POST'])
@login_required
def api_service_restart():
    if session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Permission denied. Admins only.'}), 403

    service_id = request.json.get('service_id') if request.is_json else request.form.get('service_id')
    if not service_id:
        return jsonify({'success': False, 'message': 'Missing service identification.'})

    if service_id == 'mongo-express':
        from mongodb_mgr import restart_mongo_express
        ok, msg = restart_mongo_express()
        return jsonify({'success': ok, 'message': msg})

    if service_id == 'modsec':
        res = subprocess.run(['systemctl', 'restart', 'apache2'], capture_output=True, text=True)
        if res.returncode == 0: return jsonify({'success': True, 'message': 'ModSecurity refreshed successfully.'})
        return jsonify({'success': False, 'message': f'Operation failed: {res.stderr}'})

    if service_id == 'cpanel':
        subprocess.Popen(['bash', '-c', 'sleep 1 && systemctl restart cpanel.service'])
        return jsonify({'success': True, 'message': 'Process initiated in background...'})

    if service_id in ('named', 'bind9'):
        from dns_mgr import manage_bind9_service
        ok, msg = manage_bind9_service('restart')
        return jsonify({'success': ok, 'message': msg})

    is_php_fpm = (service_id == 'php-fpm' or bool(re.fullmatch(r'php\d+\.\d+-fpm', service_id)))
    if service_id not in ['apache2', 'nginx', 'mariadb', 'mysql', 'csf'] and not is_php_fpm:
        return jsonify({'success': False, 'message': 'Forbidden infrastructure target.'})

    res = subprocess.run(['systemctl', 'restart', service_id], capture_output=True, text=True)
    if res.returncode == 0:
        extra = ""
        m_php = re.fullmatch(r'php(\d+\.\d+)-fpm', service_id)
        if is_php_fpm:
            try:
                import isolation_mgr
                ver_arg = m_php.group(1) if m_php else None
                cnt = isolation_mgr.reload_all_user_php_fpm(version=ver_arg, restart=True)
                if cnt:
                    extra = f" (plus {cnt} isolated user pool(s))"
            except Exception:
                pass
        return jsonify({'success': True, 'message': f'{service_id.title()} has been restarted successfully{extra}.'})
    else: return jsonify({'success': False, 'message': f'Crash/Timeout: {res.stderr}'})
