import os
import sqlite3
import subprocess

DB_PATH = '/var/lib/lite-cpanel/hosting.db'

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
            max_docker INTEGER DEFAULT 0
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
        cursor.execute("ALTER TABLE plans ADD COLUMN max_mongodb INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
        
    try:
        cursor.execute("ALTER TABLE plans ADD COLUMN max_docker INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
        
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
        plans[row['name']] = {
            "max_domains": row['max_domains'],
            "max_databases": row['max_databases'],
            "max_mongodb": row['max_mongodb'],
            "max_nextjs": row['max_nextjs'],
            "max_docker": row['max_docker']
        }
    conn.close()
    return plans

def add_plan(name, max_domains, max_databases, max_nextjs, max_mongodb=0, max_docker=0):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (name,))
    if cursor.fetchone():
        conn.close()
        return False, "Plan already exists."
    
    cursor.execute(
        "INSERT INTO plans (name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker) VALUES (?, ?, ?, ?, ?, ?)",
        (name, int(max_domains), int(max_databases), int(max_nextjs), int(max_mongodb), int(max_docker))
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

def update_plan(name, max_domains, max_databases, max_nextjs, max_mongodb=0, max_docker=0):
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM plans WHERE name = ?", (name,))
    if not cursor.fetchone():
        conn.close()
        return False, "Plan does not exist."
    
    cursor.execute(
        "UPDATE plans SET max_domains = ?, max_databases = ?, max_nextjs = ?, max_mongodb = ?, max_docker = ? WHERE name = ?",
        (int(max_domains), int(max_databases), int(max_nextjs), int(max_mongodb), int(max_docker), name)
    )
    conn.commit()
    conn.close()
    return True, "Plan updated successfully."

# Users Management
def get_users():
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    users = {}
    for row in cursor.fetchall():
        username = row['username']
        users[username] = {
            "plan": row['plan_name'],
            "main_domain": row['main_domain'] if 'main_domain' in row.keys() else '',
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
        return {
            "max_domains": row['max_domains'],
            "max_databases": row['max_databases'],
            "max_mongodb": row['max_mongodb'],
            "max_nextjs": row['max_nextjs'],
            "max_docker": row['max_docker']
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


def add_user(username, password, plan_name, main_domain):
    pw_ok, pw_err = validate_password_value(password, min_length=1)
    if not pw_ok:
        return False, pw_err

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
        
    # Ensure domain is not already in use
    cursor.execute("SELECT id FROM user_resources WHERE resource_type = 'domains' AND resource_name = ?", (main_domain,))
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

    cursor.execute("INSERT INTO users (username, plan_name, main_domain) VALUES (?, ?, ?)", (username, plan_name, main_domain))
    
    # Also add the main domain to user_resources
    cursor.execute("INSERT INTO user_resources (username, resource_type, resource_name) VALUES (?, ?, ?)", (username, 'domains', main_domain))
    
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
    return True, f"Plan updated successfully for {username}."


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
