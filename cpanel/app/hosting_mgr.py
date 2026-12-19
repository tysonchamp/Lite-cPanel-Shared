import os
import re
import sqlite3
import subprocess

DB_PATH = '/var/lib/lite-cpanel/hosting.db'
VALID_MAIN_DOMAIN_TYPES = ('domains', 'nextjs_apps', 'docker_apps')
MAIN_DOMAIN_TYPE_LABELS = {
    'domains': 'PHP / HTML',
    'nextjs_apps': 'Next.js',
    'docker_apps': 'Docker',
}

def _get_conn():
    # Ensure directory exists
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    _init_db(conn)
    return conn

def _init_db(conn):
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS plans (
            name TEXT PRIMARY KEY,
            max_domains INTEGER,
            max_databases INTEGER,
            max_mongodb INTEGER DEFAULT 0,
            max_nextjs INTEGER,
            max_docker INTEGER DEFAULT 0,
            cpu_quota_percent INTEGER DEFAULT 100,
            memory_max_mb INTEGER DEFAULT 1024,
            tasks_max INTEGER DEFAULT 128,
            io_weight INTEGER DEFAULT 100
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            plan_name TEXT,
            FOREIGN KEY(plan_name) REFERENCES plans(name)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            resource_type TEXT,
            resource_name TEXT,
            FOREIGN KEY(username) REFERENCES users(username)
        )
    ''')
    
    # Run migrations for existing databases
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN main_domain TEXT")
    except sqlite3.OperationalError:
        pass # Column already exists

    try:
        cursor.execute("ALTER TABLE users ADD COLUMN main_domain_type TEXT DEFAULT 'domains'")
    except sqlite3.OperationalError:
        pass # Column already exists
        
    try:
        cursor.execute("ALTER TABLE plans ADD COLUMN max_mongodb INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
        
    try:
        cursor.execute("ALTER TABLE plans ADD COLUMN max_docker INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass

    for col_def in (
        "cpu_quota_percent INTEGER DEFAULT 100",
        "memory_max_mb INTEGER DEFAULT 1024",
        "tasks_max INTEGER DEFAULT 128",
        "io_weight INTEGER DEFAULT 100",
        "disk_soft_mb INTEGER DEFAULT 0",
        "disk_hard_mb INTEGER DEFAULT 0",
        "inode_soft INTEGER DEFAULT 0",
        "inode_hard INTEGER DEFAULT 0",
    ):
        try:
            cursor.execute(f"ALTER TABLE plans ADD COLUMN {col_def}")
        except sqlite3.OperationalError:
            pass

    for ucol_def in (
        "suspended INTEGER DEFAULT 0",
        "suspend_reason TEXT DEFAULT ''",
    ):
        try:
            cursor.execute(f"ALTER TABLE users ADD COLUMN {ucol_def}")
        except sqlite3.OperationalError:
            pass

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_isolation (
            username TEXT PRIMARY KEY,
            isolated INTEGER DEFAULT 0,
            strict_php INTEGER DEFAULT 0,
            mode TEXT DEFAULT 'systemd',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS isolation_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')
        
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS nextjs_ports (
            domain TEXT PRIMARY KEY,
            port INTEGER UNIQUE
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS docker_ports (
            domain TEXT PRIMARY KEY,
            port INTEGER UNIQUE
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS dns_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS dns_zones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            owner_username TEXT NOT NULL DEFAULT 'root',
            serial INTEGER NOT NULL,
            refresh INTEGER DEFAULT 3600,
            retry INTEGER DEFAULT 1800,
            expire INTEGER DEFAULT 1209600,
            minimum_ttl INTEGER DEFAULT 3600,
            primary_ns TEXT,
            hostmaster_email TEXT,
            enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS dns_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            zone_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            ttl INTEGER DEFAULT 14400,
            priority INTEGER,
            weight INTEGER,
            port INTEGER,
            FOREIGN KEY(zone_id) REFERENCES dns_zones(id) ON DELETE CASCADE
        )
    ''')
        
    conn.commit()

# Plans Management
def get_plans():
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM plans")
    plans = {}
    for row in cursor.fetchall():
        keys = row.keys()
        plans[row['name']] = {
            "max_domains": row['max_domains'],
            "max_databases": row['max_databases'],
            "max_mongodb": row['max_mongodb'],
            "max_nextjs": row['max_nextjs'],
            "max_docker": row['max_docker'],
            "cpu_quota_percent": row['cpu_quota_percent'] if 'cpu_quota_percent' in keys and row['cpu_quota_percent'] is not None else 100,
            "memory_max_mb": row['memory_max_mb'] if 'memory_max_mb' in keys and row['memory_max_mb'] is not None else 1024,
            "tasks_max": row['tasks_max'] if 'tasks_max' in keys and row['tasks_max'] is not None else 128,
            "io_weight": row['io_weight'] if 'io_weight' in keys and row['io_weight'] is not None else 100,
            "disk_soft_mb": row['disk_soft_mb'] if 'disk_soft_mb' in keys and row['disk_soft_mb'] is not None else 0,
            "disk_hard_mb": row['disk_hard_mb'] if 'disk_hard_mb' in keys and row['disk_hard_mb'] is not None else 0,
            "inode_soft": row['inode_soft'] if 'inode_soft' in keys and row['inode_soft'] is not None else 0,
            "inode_hard": row['inode_hard'] if 'inode_hard' in keys and row['inode_hard'] is not None else 0,
        }
    conn.close()
    return plans

def add_plan(
    name,
    max_domains,
    max_databases,
    max_nextjs,
    max_mongodb=0,
    max_docker=0,
    cpu_quota_percent=100,
    memory_max_mb=1024,
    tasks_max=128,
    io_weight=100,
    disk_soft_mb=0,
    disk_hard_mb=0,
    inode_soft=0,
    inode_hard=0,
):
    try:
        ds = max(0, int(disk_soft_mb or 0))
        dh = max(0, int(disk_hard_mb or 0))
        ino_s = max(0, int(inode_soft or 0))
        ino_h = max(0, int(inode_hard or 0))
    except (TypeError, ValueError):
        return False, "Quota values must be whole numbers (0 = no limit)."
    if dh > 0 and ds > dh:
        return False, "Soft disk quota cannot exceed hard disk quota."
    if ino_h > 0 and ino_s > ino_h:
        return False, "Soft inode quota cannot exceed hard inode quota."

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (name,))
    if cursor.fetchone():
        conn.close()
        return False, "Plan already exists."
    
    cursor.execute(
        """
        INSERT INTO plans (
            name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker,
            cpu_quota_percent, memory_max_mb, tasks_max, io_weight,
            disk_soft_mb, disk_hard_mb, inode_soft, inode_hard
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            name, int(max_domains), int(max_databases), int(max_nextjs),
            int(max_mongodb), int(max_docker),
            max(10, int(cpu_quota_percent)), max(128, int(memory_max_mb)),
            max(16, int(tasks_max)), max(10, min(10000, int(io_weight))),
            ds, dh, ino_s, ino_h,
        )
    )
    conn.commit()
    conn.close()
    return True, "Plan created successfully."

def delete_plan(name):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE plan_name = ?", (name,))
    user = cursor.fetchone()
    if user:
        conn.close()
        return False, f"Plan is in use by user {user['username']}."
    
    cursor.execute("DELETE FROM plans WHERE name = ?", (name,))
    if cursor.rowcount == 0:
        conn.close()
        return False, "Plan does not exist."
    
    conn.commit()
    conn.close()
    return True, "Plan deleted."

def update_plan(
    name,
    max_domains,
    max_databases,
    max_nextjs,
    max_mongodb=0,
    max_docker=0,
    cpu_quota_percent=100,
    memory_max_mb=1024,
    tasks_max=128,
    io_weight=100,
    disk_soft_mb=0,
    disk_hard_mb=0,
    inode_soft=0,
    inode_hard=0,
):
    try:
        ds = max(0, int(disk_soft_mb or 0))
        dh = max(0, int(disk_hard_mb or 0))
        ino_s = max(0, int(inode_soft or 0))
        ino_h = max(0, int(inode_hard or 0))
    except (TypeError, ValueError):
        return False, "Quota values must be whole numbers (0 = no limit)."
    if dh > 0 and ds > dh:
        return False, "Soft disk quota cannot exceed hard disk quota."
    if ino_h > 0 and ino_s > ino_h:
        return False, "Soft inode quota cannot exceed hard inode quota."

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (name,))
    if not cursor.fetchone():
        conn.close()
        return False, "Plan does not exist."
    
    cursor.execute(
        """
        UPDATE plans SET
            max_domains = ?, max_databases = ?, max_nextjs = ?, max_mongodb = ?, max_docker = ?,
            cpu_quota_percent = ?, memory_max_mb = ?, tasks_max = ?, io_weight = ?,
            disk_soft_mb = ?, disk_hard_mb = ?, inode_soft = ?, inode_hard = ?
        WHERE name = ?
        """,
        (
            int(max_domains), int(max_databases), int(max_nextjs),
            int(max_mongodb), int(max_docker),
            max(10, int(cpu_quota_percent)), max(128, int(memory_max_mb)),
            max(16, int(tasks_max)), max(10, min(10000, int(io_weight))),
            ds, dh, ino_s, ino_h,
            name,
        )
    )
    cursor.execute("SELECT username FROM users WHERE plan_name = ?", (name,))
    plan_users = [r['username'] for r in cursor.fetchall()]
    conn.commit()
    conn.close()

    try:
        import isolation_mgr
        for uname in plan_users:
            if isolation_mgr.is_user_isolated(uname):
                isolation_mgr.apply_user_cgroups(uname)
    except Exception:
        pass
    try:
        import quota_mgr
        for uname in plan_users:
            quota_mgr.set_user_quota(uname, ds, dh, ino_s, ino_h)
    except Exception:
        pass
    return True, "Plan updated successfully."

# Users Management
def get_users():
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    users = {}
    for row in cursor.fetchall():
        username = row['username']
        keys = row.keys()
        mtype = row['main_domain_type'] if 'main_domain_type' in keys and row['main_domain_type'] in VALID_MAIN_DOMAIN_TYPES else 'domains'
        users[username] = {
            "plan": row['plan_name'],
            "main_domain": row['main_domain'] if 'main_domain' in keys else '',
            "main_domain_type": mtype,
            "suspended": bool(row['suspended']) if 'suspended' in keys else False,
            "suspend_reason": (row['suspend_reason'] or '') if 'suspend_reason' in keys else '',
            "domains": [],
            "databases": [],
            "mongodb": [],
            "nextjs_apps": [],
            "docker_apps": []
        }
        
    cursor.execute("SELECT * FROM user_resources")
    for res in cursor.fetchall():
        username = res['username']
        rtype = res['resource_type']
        rname = res['resource_name']
        if username in users and rtype in users[username]:
            users[username][rtype].append(rname)
            
    conn.close()
    return users

def get_user_data(username):
    users = get_users()
    return users.get(username)


def is_user_suspended(username):
    udata = get_user_data(username)
    if not udata:
        return False, ""
    return bool(udata.get("suspended")), str(udata.get("suspend_reason") or "")


def set_user_suspended(username, suspended, reason=""):
    """Suspend or unsuspend a shared hosting account without deleting any data."""
    uname = str(username or "").strip()
    if not uname:
        return False, "Username is required."
    clean_reason = str(reason or "").strip()[:240]
    susp_int = 1 if suspended else 0

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT username, main_domain FROM users WHERE username = ?", (uname,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return False, f"User '{uname}' not found."

    cursor.execute(
        "UPDATE users SET suspended = ?, suspend_reason = ? WHERE username = ?",
        (susp_int, clean_reason if suspended else "", uname),
    )
    cursor.execute("SELECT resource_name FROM user_resources WHERE username = ? AND resource_type = 'domains'", (uname,))
    user_domains = [r['resource_name'] for r in cursor.fetchall()]
    main_dom = (row['main_domain'] or '').strip()
    if main_dom and main_dom not in user_domains:
        user_domains.append(main_dom)
    conn.commit()
    conn.close()

    # Toggle Pure-FTPd virtual user status cleanly (never deletes account)
    try:
        import ftp_mgr
        if ftp_mgr.check_pureftpd_installed() and ftp_mgr.pure_ftp_user_exists(uname):
            ftp_mgr.toggle_ftp_user_status(uname, enable=(not suspended))
    except Exception:
        pass

    # Apply / remove 503 Account Suspended page on owned web domains
    try:
        import webrules_mgr
        for dom in user_domains:
            webrules_mgr.set_account_suspension_page(dom, bool(suspended), reason=clean_reason)
    except Exception:
        pass

    state = "suspended" if suspended else "unsuspended"
    return True, f"Account '{uname}' has been {state} (all data preserved)."

def get_user_plan_limits(username):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT p.* FROM plans p 
        JOIN users u ON p.name = u.plan_name 
        WHERE u.username = ?
    ''', (username,))
    row = cursor.fetchone()
    conn.close()
    if row:
        keys = row.keys()
        return {
            "max_domains": row['max_domains'],
            "max_databases": row['max_databases'],
            "max_mongodb": row['max_mongodb'],
            "max_nextjs": row['max_nextjs'],
            "max_docker": row['max_docker'],
            "cpu_quota_percent": row['cpu_quota_percent'] if 'cpu_quota_percent' in keys and row['cpu_quota_percent'] is not None else 100,
            "memory_max_mb": row['memory_max_mb'] if 'memory_max_mb' in keys and row['memory_max_mb'] is not None else 1024,
            "tasks_max": row['tasks_max'] if 'tasks_max' in keys and row['tasks_max'] is not None else 128,
            "io_weight": row['io_weight'] if 'io_weight' in keys and row['io_weight'] is not None else 100,
            "disk_soft_mb": row['disk_soft_mb'] if 'disk_soft_mb' in keys and row['disk_soft_mb'] is not None else 0,
            "disk_hard_mb": row['disk_hard_mb'] if 'disk_hard_mb' in keys and row['disk_hard_mb'] is not None else 0,
            "inode_soft": row['inode_soft'] if 'inode_soft' in keys and row['inode_soft'] is not None else 0,
            "inode_hard": row['inode_hard'] if 'inode_hard' in keys and row['inode_hard'] is not None else 0,
        }
    return None

def validate_password_value(password, min_length=6):
    """Validate a password string for system and service password updates."""
    if not password or not isinstance(password, str):
        return False, "Password is required."
    if any(ch in password for ch in ("\n", "\r", "\x00")):
        return False, "Password contains invalid control characters."
    if len(password) < min_length:
        return False, f"Password must be at least {min_length} characters long."
    return True, ""


def _inspect_domain_vhost_type(domain):
    """Detect existing vhost type ('nextjs_apps', 'docker_apps', 'domains', or None) and proxy port."""
    candidates = [
        f"/etc/nginx/sites-available/{domain}",
        f"/etc/apache2/sites-available/{domain}.conf",
        f"/etc/apache2/sites-available/{domain}-le-ssl.conf",
    ]
    found_any = False
    detected_type = None
    detected_port = None

    for path in candidates:
        if not os.path.exists(path):
            continue
        found_any = True
        try:
            with open(path, 'r') as f:
                content = f.read()
        except OSError:
            continue

        if '# NEXTJS_APP' in content:
            detected_type = 'nextjs_apps'
        elif '# DOCKER_APP' in content and detected_type is None:
            detected_type = 'docker_apps'

        if detected_port is None:
            m = re.search(
                r'(?:proxy_pass|ProxyPass\s+/)\s+http://(?:127\.0\.0\.1|localhost):(\d+)',
                content,
            )
            if m:
                try:
                    detected_port = int(m.group(1))
                except ValueError:
                    pass

    if detected_type is None and found_any:
        detected_type = 'domains'
    return detected_type, detected_port


def _upsert_port_mapping(table_name, domain, port):
    """Record a specific port mapping for a domain if not already stored."""
    if table_name not in ('nextjs_ports', 'docker_ports') or not port:
        return
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute(f"SELECT port FROM {table_name} WHERE domain = ?", (domain,))
    if not cursor.fetchone():
        try:
            cursor.execute(
                f"INSERT OR IGNORE INTO {table_name} (domain, port) VALUES (?, ?)",
                (domain, int(port)),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            pass
    conn.close()


def add_user(username, password, plan_name, main_domain, main_domain_type='domains'):
    from security_mgr import validate_input

    pw_ok, pw_err = validate_password_value(password, min_length=1)
    if not pw_ok:
        return False, pw_err

    main_domain = (main_domain or '').strip().lower()
    dom_ok, dom_err = validate_input(main_domain, 'domain')
    if not dom_ok:
        return False, f"Invalid main domain: {dom_err}"

    main_domain_type = (main_domain_type or 'domains').strip()
    if main_domain_type not in VALID_MAIN_DOMAIN_TYPES:
        return False, "Invalid main domain application type."

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (plan_name,))
    if not cursor.fetchone():
        conn.close()
        return False, "Plan does not exist."
    
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        return False, "User already exists in cPanel."
        
    # Ensure domain is not already in use across any web resource type
    cursor.execute(
        "SELECT id FROM user_resources WHERE resource_type IN ('domains', 'nextjs_apps', 'docker_apps') AND resource_name = ?",
        (main_domain,),
    )
    if cursor.fetchone():
        conn.close()
        return False, "Main domain is already in use by another user."

    cursor.execute("SELECT username FROM users WHERE main_domain = ?", (main_domain,))
    if cursor.fetchone():
        conn.close()
        return False, "Main domain is already in use by another user."
    
    # Create Linux User
    try:
        res = subprocess.run(['id', '-u', username], capture_output=True)
        if res.returncode != 0:
            # User doesn't exist, create it
            subprocess.run(['useradd', '-m', '-s', '/bin/bash', username], check=True)
        
        # Set password
        subprocess.run(['chpasswd'], input=f"{username}:{password}", text=True, check=True)
        
        # Create public_html
        home_dir = f"/home/{username}"
        public_html = f"{home_dir}/public_html"
        os.makedirs(public_html, exist_ok=True)
        # Fix permissions so webserver can access it (usually setting parent to 755 or 711)
        subprocess.run(['chmod', '711', home_dir], check=False)
        subprocess.run(['chown', '-R', f"{username}:{username}", public_html], check=True)
        subprocess.run(['chmod', '755', public_html], check=True)
        
    except Exception as e:
        conn.close()
        return False, f"Failed to create system user: {str(e)}"

    cursor.execute(
        "INSERT INTO users (username, plan_name, main_domain, main_domain_type) VALUES (?, ?, ?, ?)",
        (username, plan_name, main_domain, main_domain_type),
    )
    
    # Also add the main domain to user_resources under its chosen type
    cursor.execute(
        "INSERT INTO user_resources (username, resource_type, resource_name) VALUES (?, ?, ?)",
        (username, main_domain_type, main_domain),
    )
    
    conn.commit()
    conn.close()
    return True, "User created successfully."

def delete_user_with_report(username):
    """Delete a shared hosting user and every associated system/panel resource."""
    from user_cleanup_mgr import (
        cleanup_user_system_resources,
        format_cleanup_summary,
        is_valid_target_username,
    )

    if not is_valid_target_username(username):
        return False, "Invalid or protected username.", {}

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT username, main_domain FROM users WHERE username = ?", (username,))
    user_row = cursor.fetchone()
    if not user_row:
        conn.close()
        return False, "User not found.", {}

    main_domain = user_row["main_domain"]
    cursor.execute(
        "SELECT resource_type, resource_name FROM user_resources WHERE username = ?",
        (username,),
    )
    resources = {}
    for row in cursor.fetchall():
        resources.setdefault(row["resource_type"], []).append(row["resource_name"])
    conn.close()

    report = cleanup_user_system_resources(username, main_domain=main_domain, resources=resources)

    conn = _get_conn()
    cursor = conn.cursor()
    for domain in report.get("all_domains", []):
        cursor.execute("DELETE FROM nextjs_ports WHERE domain = ?", (domain,))
        cursor.execute("DELETE FROM docker_ports WHERE domain = ?", (domain,))
    cursor.execute("DELETE FROM user_resources WHERE username = ?", (username,))
    cursor.execute("DELETE FROM users WHERE username = ?", (username,))
    conn.commit()
    conn.close()

    summary = format_cleanup_summary(username, report)
    return True, summary, report


def delete_user(username):
    """Delete a shared hosting user and all associated system and database resources."""
    ok, msg, report = delete_user_with_report(username)
    if ok and report.get("warnings"):
        return ok, f"{msg} Warnings: {'; '.join(report['warnings'])}"
    return ok, msg

def update_user_plan(username, new_plan_name):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (new_plan_name,))
    if not cursor.fetchone():
        conn.close()
        return False, "Plan does not exist."
        
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if not cursor.fetchone():
        conn.close()
        return False, "User not found."
        
    cursor.execute("UPDATE users SET plan_name = ? WHERE username = ?", (new_plan_name, username))
    conn.commit()
    conn.close()
    try:
        import isolation_mgr
        if isolation_mgr.is_user_isolated(username):
            isolation_mgr.apply_user_cgroups(username)
    except Exception:
        pass
    return True, f"Plan updated successfully for {username}."


def update_user_main_domain_type(username, new_type):
    """Switch a user's main domain between PHP/HTML, Next.js App, and Docker App."""
    new_type = (new_type or '').strip()
    if new_type not in VALID_MAIN_DOMAIN_TYPES:
        return False, "Invalid main domain application type."

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT username, main_domain, main_domain_type FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    if not row:
        conn.close()
        return False, "User not found."

    main_domain = row['main_domain'] or ''
    old_type = (
        row['main_domain_type']
        if 'main_domain_type' in row.keys() and row['main_domain_type'] in VALID_MAIN_DOMAIN_TYPES
        else 'domains'
    )
    if not main_domain:
        conn.close()
        return False, f"User '{username}' does not have a main domain configured."

    cursor.execute(
        "SELECT resource_type FROM user_resources WHERE username = ? AND resource_name = ? AND resource_type IN ('domains', 'nextjs_apps', 'docker_apps')",
        (username, main_domain),
    )
    existing_types = {r['resource_type'] for r in cursor.fetchall()}
    conn.close()

    existing_vhost_type, detected_port = _inspect_domain_vhost_type(main_domain)
    extra_note = ""

    if new_type == 'nextjs_apps':
        if existing_vhost_type == 'nextjs_apps':
            if detected_port:
                _upsert_port_mapping('nextjs_ports', main_domain, detected_port)
            if not get_nextjs_port(main_domain):
                allocate_nextjs_port(main_domain)
            extra_note = f" (existing Next.js proxy on port {get_nextjs_port(main_domain)} preserved)"
        else:
            from nextjs_mgr import add_nextjs_app
            port = allocate_nextjs_port(main_domain)
            ok_vh, msg_vh = add_nextjs_app(main_domain, port, role='user', username=username, is_main=True)
            if not ok_vh:
                return False, f"Failed converting main domain to Next.js app: {msg_vh}"
            extra_note = f" (Next.js proxy configured on port {port})"
    elif new_type == 'docker_apps':
        if existing_vhost_type == 'docker_apps':
            if detected_port:
                _upsert_port_mapping('docker_ports', main_domain, detected_port)
            if not get_docker_port(main_domain):
                allocate_docker_port(main_domain)
            extra_note = f" (existing Docker proxy on port {get_docker_port(main_domain)} preserved)"
        else:
            from docker_mgr import add_docker_app
            port = allocate_docker_port(main_domain)
            ok_vh, msg_vh = add_docker_app(main_domain, port, role='user', username=username, is_main=True)
            if not ok_vh:
                return False, f"Failed converting main domain to Docker app: {msg_vh}"
            extra_note = f" (Docker proxy configured on port {port})"
    else:
        if existing_vhost_type == 'domains':
            extra_note = " (existing PHP/HTML vhost preserved)"
        else:
            from domains_mgr import add_virtual_host
            ok_vh, msg_vh = add_virtual_host(main_domain, role='user', username=username, is_main=True)
            if not ok_vh:
                return False, f"Failed converting main domain to PHP/HTML domain: {msg_vh}"
            release_nextjs_port(main_domain)
            release_docker_port(main_domain)
            extra_note = " (PHP/HTML virtual host configured)"

    if (
        existing_vhost_type != new_type
        and os.path.exists(f"/etc/apache2/sites-available/{main_domain}-le-ssl.conf")
    ):
        extra_note += "; regenerate SSL if HTTPS is enabled so the Apache SSL vhost reflects the new app type"

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET main_domain_type = ? WHERE username = ?",
        (new_type, username),
    )
    cursor.execute(
        "DELETE FROM user_resources WHERE username = ? AND resource_name = ? AND resource_type IN ('domains', 'nextjs_apps', 'docker_apps')",
        (username, main_domain),
    )
    cursor.execute(
        "INSERT INTO user_resources (username, resource_type, resource_name) VALUES (?, ?, ?)",
        (username, new_type, main_domain),
    )
    conn.commit()
    conn.close()

    if old_type == new_type and existing_types == {new_type}:
        return True, f"Main domain '{main_domain}' verified as {MAIN_DOMAIN_TYPE_LABELS[new_type]}{extra_note}."
    return True, f"Main domain '{main_domain}' updated to {MAIN_DOMAIN_TYPE_LABELS[new_type]} for {username}{extra_note}."


def change_user_password(username, new_password):
    """Reset or change the Linux/cPanel password for a shared hosting user."""
    from user_cleanup_mgr import is_valid_target_username

    if not is_valid_target_username(username):
        return False, "Invalid or protected username."

    pw_ok, pw_err = validate_password_value(new_password, min_length=6)
    if not pw_ok:
        return False, pw_err

    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if not cursor.fetchone():
        conn.close()
        return False, "User not found."
    conn.close()

    try:
        res = subprocess.run(['id', '-u', username], capture_output=True, text=True)
        if res.returncode != 0:
            return False, f"System user '{username}' does not exist."

        subprocess.run(
            ['chpasswd'],
            input=f"{username}:{new_password}\n",
            text=True,
            check=True,
            capture_output=True,
        )
        return True, f"Password updated successfully for {username}."
    except subprocess.CalledProcessError as e:
        err = (e.stderr or e.stdout or str(e)).strip()
        return False, f"Failed to update password for {username}: {err}"
    except Exception as e:
        return False, f"Failed to update password for {username}: {str(e)}"

# Resource Tracking
def add_user_resource(username, resource_type, resource_name):
    """resource_type: 'domains', 'databases', 'nextjs_apps'"""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if not cursor.fetchone():
        conn.close()
        return False
        
    cursor.execute(
        "SELECT id FROM user_resources WHERE username = ? AND resource_type = ? AND resource_name = ?",
        (username, resource_type, resource_name)
    )
    if not cursor.fetchone():
        cursor.execute(
            "INSERT INTO user_resources (username, resource_type, resource_name) VALUES (?, ?, ?)",
            (username, resource_type, resource_name)
        )
        conn.commit()
    conn.close()
    return True

def remove_user_resource(username, resource_type, resource_name):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM user_resources WHERE username = ? AND resource_type = ? AND resource_name = ?",
        (username, resource_type, resource_name)
    )
    conn.commit()
    conn.close()
    return True

def can_add_resource(username, resource_type):
    """Check if the user has reached their plan limit."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT p.max_domains, p.max_databases, p.max_mongodb, p.max_nextjs, p.max_docker 
        FROM plans p 
        JOIN users u ON p.name = u.plan_name 
        WHERE u.username = ?
    ''', (username,))
    plan = cursor.fetchone()
    if not plan:
        conn.close()
        return False
        
    cursor.execute(
        "SELECT COUNT(*) as count FROM user_resources WHERE username = ? AND resource_type = ?",
        (username, resource_type)
    )
    current_count = cursor.fetchone()['count']
    conn.close()
    
    if resource_type == "domains":
        return current_count < plan['max_domains']
    elif resource_type == 'databases':
        return current_count < plan['max_databases']
    elif resource_type == 'mongodb':
        return current_count < plan['max_mongodb']
    elif resource_type == 'nextjs_apps':
        return current_count < plan['max_nextjs']
    elif resource_type == 'docker_apps':
        return current_count < plan['max_docker']
    return False

def get_nextjs_port(domain):
    """Retrieve the allocated port for a domain, if it exists."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT port FROM nextjs_ports WHERE domain = ?", (domain,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return row['port']
    return None

def allocate_nextjs_port(domain):
    """Allocates and saves a new unique port for a Next.js app, starting from 3000."""
    existing_port = get_nextjs_port(domain)
    if existing_port:
        return existing_port
        
    conn = _get_conn()
    cursor = conn.cursor()
    
    # Get max port currently assigned
    cursor.execute("SELECT MAX(port) as max_port FROM nextjs_ports")
    row = cursor.fetchone()
    max_port = row['max_port'] if row and row['max_port'] is not None else 2999
    
    new_port = max_port + 1
    
    cursor.execute("INSERT INTO nextjs_ports (domain, port) VALUES (?, ?)", (domain, new_port))
    conn.commit()
    conn.close()
    
    return new_port

def release_nextjs_port(domain):
    """Release the allocated port for a Next.js domain."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM nextjs_ports WHERE domain = ?", (domain,))
    conn.commit()
    conn.close()

def get_docker_port(domain):
    """Retrieve the allocated port for a docker domain, if it exists."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT port FROM docker_ports WHERE domain = ?", (domain,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return row['port']
    return None

def allocate_docker_port(domain):
    """Allocates and saves a new unique port for a Docker proxy, starting from 9000."""
    existing_port = get_docker_port(domain)
    if existing_port:
        return existing_port
        
    conn = _get_conn()
    cursor = conn.cursor()
    
    # Get max port currently assigned
    cursor.execute("SELECT MAX(port) as max_port FROM docker_ports")
    row = cursor.fetchone()
    max_port = row['max_port'] if row and row['max_port'] is not None else 8999
    
    new_port = max_port + 1
    
    cursor.execute("INSERT INTO docker_ports (domain, port) VALUES (?, ?)", (domain, new_port))
    conn.commit()
    conn.close()
    
    return new_port

def release_docker_port(domain):
    """Release the allocated port for a docker domain."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM docker_ports WHERE domain = ?", (domain,))
    conn.commit()
    conn.close()



def get_owner_of_resource(resource_type, resource_name):
    """Find which user owns a domain, db, etc."""
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT username FROM user_resources WHERE resource_type = ? AND resource_name = ?",
        (resource_type, resource_name)
    )
    row = cursor.fetchone()
    conn.close()
    if row:
        return row['username']
    return None
