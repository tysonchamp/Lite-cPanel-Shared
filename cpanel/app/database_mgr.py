import gzip
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
import pymysql
from hosting_mgr import (
    can_add_resource,
    add_user_resource,
    remove_user_resource,
    get_owner_of_resource,
    get_users,
)

SYSTEM_USERS = (
    'root',
    'mysql',
    'mariadb.sys',
    'mysql.sys',
    'mysql.session',
    'mysql.infoschema',
    'debian-sys-maint',
    'admin',
    'phpmyadmin',
)

ALLOWED_IMPORT_EXTENSIONS = ('.sql', '.sql.gz', '.gz', '.zip')
IMPORT_STAGING_DIR = '/var/lib/lite-cpanel/tmp_imports'
_IMPORT_JOBS = {}
_IMPORT_JOBS_LOCK = threading.Lock()


def _is_system_user(db_user):
    return (db_user or '').strip().lower() in {s.lower() for s in SYSTEM_USERS}


def _get_mysql_root_credentials():
    """Return (password, unix_socket) discovered from lite-cpanel config and common sockets."""
    password = ''
    pass_file = '/var/lib/lite-cpanel/.passwords'
    if os.path.exists(pass_file):
        try:
            with open(pass_file, 'r') as f:
                for line in f:
                    if line.startswith('MySQL Root Password:'):
                        password = line.split(':', 1)[1].strip()
                        break
        except OSError:
            pass

    sock = None
    for s in ('/var/run/mysqld/mysqld.sock', '/tmp/mysql.sock'):
        if os.path.exists(s):
            sock = s
            break
    return password, sock


def get_mysql_connection():
    """
    Attempts to connect to MySQL as root.
    It checks common locations for the root password created by the stack installer.
    """
    password, sock = _get_mysql_root_credentials()

    try:
        if sock:
            return pymysql.connect(
                unix_socket=sock,
                user='root',
                password=password,
                cursorclass=pymysql.cursors.DictCursor,
            )
        return pymysql.connect(
            host='localhost',
            user='root',
            password=password,
            cursorclass=pymysql.cursors.DictCursor,
        )
    except pymysql.MySQLError:
        # Maybe passwordless root login is enabled via unix_socket
        try:
            if sock:
                return pymysql.connect(
                    unix_socket=sock,
                    user='root',
                    cursorclass=pymysql.cursors.DictCursor,
                )
            return pymysql.connect(
                host='localhost',
                user='root',
                cursorclass=pymysql.cursors.DictCursor,
            )
        except pymysql.MySQLError:
            return None


def _get_user_owned_databases(username):
    user_db = get_users()
    return set(user_db.get(username, {}).get('databases', []))


def _user_can_manage_db_user(cursor, username, db_user, host=None):
    """Ensure a shared user only manages MySQL accounts belonging to them and not other tenants."""
    if not username or not db_user or _is_system_user(db_user):
        return False
    owned_dbs = _get_user_owned_databases(username)
    if host is not None:
        cursor.execute("SELECT DISTINCT Db FROM mysql.db WHERE User = %s AND Host = %s", (db_user, host))
    else:
        cursor.execute("SELECT DISTINCT Db FROM mysql.db WHERE User = %s", (db_user,))
    granted_dbs = {row['Db'] for row in cursor.fetchall()}

    # Never allow modifying a user that holds privileges on any database owned by someone else
    if granted_dbs - owned_dbs:
        return False
    return db_user.startswith(f"{username}_") or bool(granted_dbs & owned_dbs)


def _format_user_id_host(db_user, host):
    user_esc = db_user.replace("'", "''").replace("%", "%%")
    host_esc = host.replace("'", "''").replace("%", "%%")
    return user_esc, host_esc


def get_databases():
    """Returns a list of user databases (excluding system DBs)."""
    conn = get_mysql_connection()
    if not conn:
        return []
    try:
        with conn.cursor() as cursor:
            cursor.execute("SHOW DATABASES")
            dbs = cursor.fetchall()
            return [
                db['Database']
                for db in dbs
                if db['Database'] not in ('information_schema', 'mysql', 'performance_schema', 'sys')
            ]
    finally:
        conn.close()


def _is_readonly_grant(row):
    return (
        row.get('Select_priv') == 'Y'
        and row.get('Insert_priv') == 'N'
        and row.get('Update_priv') == 'N'
        and row.get('Delete_priv') == 'N'
        and row.get('Create_priv') == 'N'
        and row.get('Drop_priv') == 'N'
        and row.get('Alter_priv') == 'N'
    )


def get_database_details(role='admin', username=None):
    """
    Returns a list of dicts with db name, plus all non-system users, allowed hosts,
    and permissions ('readonly' vs 'readwrite'). Filtered by ownership if role != 'admin'.
    """
    conn = get_mysql_connection()
    if not conn:
        return []
    try:
        with conn.cursor() as cursor:
            cursor.execute("SHOW DATABASES")
            raw_dbs = [
                db['Database']
                for db in cursor.fetchall()
                if db['Database'] not in ('information_schema', 'mysql', 'performance_schema', 'sys')
            ]

            if role == 'user' and username:
                owned_dbs = _get_user_owned_databases(username)
                raw_dbs = [db for db in raw_dbs if db in owned_dbs]

            result = []
            for db in raw_dbs:
                cursor.execute(
                    "SELECT User, Host, Select_priv, Insert_priv, Update_priv, Delete_priv, "
                    "Create_priv, Drop_priv, Alter_priv "
                    "FROM mysql.db WHERE Db = %s ORDER BY User, Host",
                    (db,),
                )
                users = []
                for u in cursor.fetchall():
                    if _is_system_user(u['User']):
                        continue
                    is_ro = _is_readonly_grant(u)
                    users.append({
                        'User': u['User'],
                        'Host': u['Host'],
                        'permission': 'readonly' if is_ro else 'readwrite',
                        'permission_label': 'Read Only' if is_ro else 'Read & Write',
                    })
                result.append({'name': db, 'users': users})
            return result
    finally:
        conn.close()


def get_all_mysql_users(role='admin', username=None):
    """Return distinct MySQL usernames (scoped to the user for shared tenants)."""
    conn = get_mysql_connection()
    if not conn:
        return []
    try:
        with conn.cursor() as cursor:
            placeholders = ', '.join(['%s'] * len(SYSTEM_USERS))
            cursor.execute(
                f"SELECT DISTINCT User FROM mysql.user WHERE LOWER(User) NOT IN ({placeholders}) ORDER BY User",
                [s.lower() for s in SYSTEM_USERS],
            )
            all_names = [row['User'] for row in cursor.fetchall()]
            if role != 'user' or not username:
                return all_names
            return [name for name in all_names if _user_can_manage_db_user(cursor, username, name)]
    except Exception:
        return []
    finally:
        conn.close()


def get_all_users_details(role='admin', username=None):
    """
    Returns non-system MySQL users, host access, and assigned databases/permissions.
    Shared users only see their own prefixed/assigned accounts.
    """
    conn = get_mysql_connection()
    if not conn:
        return []
    try:
        with conn.cursor() as cursor:
            placeholders = ', '.join(['%s'] * len(SYSTEM_USERS))
            cursor.execute(
                f"SELECT User, Host FROM mysql.user WHERE LOWER(User) NOT IN ({placeholders}) ORDER BY User, Host",
                [s.lower() for s in SYSTEM_USERS],
            )
            raw_users = cursor.fetchall()
            owned_dbs = _get_user_owned_databases(username) if (role == 'user' and username) else None

            users = []
            for u in raw_users:
                if role == 'user' and username:
                    if not _user_can_manage_db_user(cursor, username, u['User'], u['Host']):
                        continue
                cursor.execute(
                    "SELECT Db, Select_priv, Insert_priv, Update_priv, Delete_priv, "
                    "Create_priv, Drop_priv, Alter_priv FROM mysql.db WHERE User = %s AND Host = %s ORDER BY Db",
                    (u['User'], u['Host']),
                )
                dbs = []
                for g in cursor.fetchall():
                    if owned_dbs is not None and g['Db'] not in owned_dbs:
                        continue
                    is_ro = _is_readonly_grant(g)
                    dbs.append({
                        'db_name': g['Db'],
                        'permission': 'readonly' if is_ro else 'readwrite',
                        'permission_label': 'Read Only' if is_ro else 'Read & Write',
                    })
                users.append({
                    'User': u['User'],
                    'Host': u['Host'],
                    'databases': dbs,
                    'is_unassigned': len(dbs) == 0,
                })
            return users
    except Exception:
        return []
    finally:
        conn.close()


def change_user_password(db_user, host, new_password, role='admin', username=None):
    if not db_user:
        return False, "Database user is required."
    if not new_password:
        return False, "New password cannot be empty."
    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be modified."

    host = (host or 'localhost').strip()
    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."
    try:
        with conn.cursor() as cursor:
            if role == 'user' and not _user_can_manage_db_user(cursor, username, db_user, host):
                return False, "Access denied: you cannot manage this database user."
            user_esc, host_esc = _format_user_id_host(db_user, host)
            cursor.execute(
                f"ALTER USER '{user_esc}'@'{host_esc}' IDENTIFIED BY %s",
                (new_password,),
            )
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        return True, f"Password updated for {db_user}@{host}."
    except pymysql.MySQLError as e:
        try:
            with conn.cursor() as cursor:
                user_esc, host_esc = _format_user_id_host(db_user, host)
                cursor.execute(
                    f"SET PASSWORD FOR '{user_esc}'@'{host_esc}' = PASSWORD(%s)",
                    (new_password,),
                )
                cursor.execute("FLUSH PRIVILEGES")
            conn.commit()
            return True, f"Password updated for {db_user}@{host}."
        except Exception:
            return False, f"Error: {str(e)}"
    finally:
        conn.close()


def update_user_host(db_name, db_user, old_host, new_host, role='admin', username=None):
    """
    Changes a user's host, toggling between 'localhost' (local-only), a specific IP,
    or '%' (remote access allowed).
    """
    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be modified."

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."
    try:
        with conn.cursor() as cursor:
            if role == 'user':
                if db_name and db_name not in _get_user_owned_databases(username):
                    return False, "Access denied: you do not own this database."
                if not _user_can_manage_db_user(cursor, username, db_user, old_host):
                    return False, "Access denied: you cannot manage this database user."
            user_esc, old_host_esc = _format_user_id_host(db_user, old_host)
            _, new_host_esc = _format_user_id_host(db_user, new_host)
            cursor.execute(
                f"RENAME USER '{user_esc}'@'{old_host_esc}' TO '{user_esc}'@'{new_host_esc}'"
            )
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        label = 'remote (%)' if new_host == '%' else ('local (localhost)' if new_host == 'localhost' else new_host)
        return True, f"{db_user} host updated to {label}."
    except pymysql.MySQLError as e:
        return False, f"Error: {str(e)}"
    finally:
        conn.close()


def create_database(db_name, db_user, db_pass, role='admin', username=None):
    if role == 'user' and username:
        if not can_add_resource(username, 'databases'):
            return False, "Database limit reached for your plan."

        if not db_name.startswith(f"{username}_"):
            db_name = f"{username}_{db_name}"
        if not db_user.startswith(f"{username}_"):
            db_user = f"{username}_{db_user}"

    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be created."

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cursor:
            db_name_esc = db_name.replace('`', '``')
            user_host, _ = _format_user_id_host(db_user, 'localhost')

            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name_esc}`")
            cursor.execute(
                f"CREATE USER IF NOT EXISTS '{user_host}'@'localhost' IDENTIFIED BY %s",
                (db_pass,),
            )
            cursor.execute(
                f"ALTER USER '{user_host}'@'localhost' IDENTIFIED BY %s",
                (db_pass,),
            )
            cursor.execute(f"GRANT ALL PRIVILEGES ON `{db_name_esc}`.* TO '{user_host}'@'localhost'")
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()

        if role == 'user' and username:
            add_user_resource(username, 'databases', db_name)

        return True, f"Database '{db_name}' and user '{db_user}' created successfully."
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    finally:
        if conn:
            conn.close()


def delete_database(db_name, role='admin', username=None):
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "Access denied: you do not own this database."

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    dropped_users = []
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT User, Host FROM mysql.db WHERE Db = %s", (db_name,))
            affected_users = cursor.fetchall()

            for u in affected_users:
                if _is_system_user(u['User']):
                    continue
                user_esc, host_esc = _format_user_id_host(u['User'], u['Host'])
                cursor.execute(
                    "SELECT COUNT(*) as cnt FROM mysql.db WHERE User = %s AND Host = %s AND Db != %s",
                    (u['User'], u['Host'], db_name),
                )
                row = cursor.fetchone()
                other_db_count = row['cnt'] if row else 0

                if other_db_count == 0:
                    cursor.execute(f"DROP USER IF EXISTS '{user_esc}'@'{host_esc}'")
                    dropped_users.append(f"{u['User']}@{u['Host']}")
                else:
                    db_esc = db_name.replace('`', '``')
                    cursor.execute(
                        f"REVOKE ALL PRIVILEGES ON `{db_esc}`.* FROM '{user_esc}'@'{host_esc}'"
                    )

            db_esc = db_name.replace('`', '``')
            cursor.execute(f"DROP DATABASE IF EXISTS `{db_esc}`")
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()

        owner = username if (role == 'user' and username) else get_owner_of_resource('databases', db_name)
        if owner:
            remove_user_resource(owner, 'databases', db_name)

        msg = "Database deleted successfully."
        if dropped_users:
            msg += f" Removed users: {', '.join(dropped_users)}."
        return True, msg
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    finally:
        if conn:
            conn.close()


def attach_user_to_db(db_name, db_user, host='localhost', password=None, permission='readonly', role='admin', username=None):
    """
    Attaches a user to a database with 'readonly' or 'readwrite' permission.
    Shared users are restricted to their own databases and auto-prefixed usernames.
    """
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "Access denied: you do not own the target database."
        if not db_user.startswith(f"{username}_"):
            db_user = f"{username}_{db_user}"

    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be modified."

    if permission not in ('readonly', 'readwrite'):
        return False, "Invalid permission level. Must be 'readonly' or 'readwrite'."

    host = (host or 'localhost').strip()
    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cursor:
            db_name_esc = db_name.replace('`', '``')
            user_sql_esc, host_sql_esc = _format_user_id_host(db_user, host)

            if role == 'user':
                cursor.execute("SELECT DISTINCT Db FROM mysql.db WHERE User = %s AND Host = %s", (db_user, host))
                other_dbs = {r['Db'] for r in cursor.fetchall()} - _get_user_owned_databases(username)
                if other_dbs:
                    return False, "Access denied: this user belongs to another account."

            cursor.execute("SELECT User, Host FROM mysql.user WHERE User = %s AND Host = %s", (db_user, host))
            user_exists = cursor.fetchone() is not None

            if not user_exists:
                if not password:
                    return False, f"Password is required to create new user '{db_user}'@'{host}'."
                cursor.execute(
                    f"CREATE USER '{user_sql_esc}'@'{host_sql_esc}' IDENTIFIED BY %s",
                    (password,),
                )
            elif password:
                cursor.execute(
                    f"ALTER USER '{user_sql_esc}'@'{host_sql_esc}' IDENTIFIED BY %s",
                    (password,),
                )

            if permission == 'readonly':
                try:
                    cursor.execute(f"REVOKE ALL PRIVILEGES ON `{db_name_esc}`.* FROM '{user_sql_esc}'@'{host_sql_esc}'")
                except pymysql.MySQLError:
                    pass
                cursor.execute(f"GRANT SELECT, SHOW VIEW ON `{db_name_esc}`.* TO '{user_sql_esc}'@'{host_sql_esc}'")
            else:
                cursor.execute(f"GRANT ALL PRIVILEGES ON `{db_name_esc}`.* TO '{user_sql_esc}'@'{host_sql_esc}'")

            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        perm_label = "Read Only" if permission == 'readonly' else "Read & Write"
        return True, f"User '{db_user}'@'{host}' attached to '{db_name}' with {perm_label} permissions."
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    except Exception as e:
        return False, f"Error: {str(e)}"
    finally:
        conn.close()


def set_user_permissions(db_name, db_user, host, permission='readonly', role='admin', username=None):
    """Updates an existing user's permissions on a database to 'readonly' or 'readwrite'."""
    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be modified."

    if permission not in ('readonly', 'readwrite'):
        return False, "Invalid permission level. Must be 'readonly' or 'readwrite'."

    host = (host or 'localhost').strip()
    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cursor:
            if role == 'user':
                if not username or db_name not in _get_user_owned_databases(username):
                    return False, "Access denied: you do not own this database."
                if not _user_can_manage_db_user(cursor, username, db_user, host):
                    return False, "Access denied: you cannot manage this database user."

            db_name_esc = db_name.replace('`', '``')
            user_sql_esc, host_sql_esc = _format_user_id_host(db_user, host)

            if permission == 'readonly':
                try:
                    cursor.execute(f"REVOKE ALL PRIVILEGES ON `{db_name_esc}`.* FROM '{user_sql_esc}'@'{host_sql_esc}'")
                except pymysql.MySQLError:
                    pass
                cursor.execute(f"GRANT SELECT, SHOW VIEW ON `{db_name_esc}`.* TO '{user_sql_esc}'@'{host_sql_esc}'")
            else:
                cursor.execute(f"GRANT ALL PRIVILEGES ON `{db_name_esc}`.* TO '{user_sql_esc}'@'{host_sql_esc}'")

            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        perm_label = "Read Only" if permission == 'readonly' else "Read & Write (All Privileges)"
        return True, f"Permissions for '{db_user}'@'{host}' on '{db_name}' updated to {perm_label}."
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()


def detach_user_from_db(db_name, db_user, host, delete_user=False, role='admin', username=None):
    """Detaches a user from a database and optionally drops the MySQL account."""
    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be detached."

    host = (host or 'localhost').strip()
    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cursor:
            if role == 'user':
                if not username or db_name not in _get_user_owned_databases(username):
                    return False, "Access denied: you do not own this database."
                if not _user_can_manage_db_user(cursor, username, db_user, host):
                    return False, "Access denied: you cannot manage this database user."

            db_name_esc = db_name.replace('`', '``')
            user_sql_esc, host_sql_esc = _format_user_id_host(db_user, host)

            try:
                cursor.execute(f"REVOKE ALL PRIVILEGES ON `{db_name_esc}`.* FROM '{user_sql_esc}'@'{host_sql_esc}'")
            except pymysql.MySQLError:
                pass

            msg = f"User '{db_user}'@'{host}' detached from '{db_name}'."
            if delete_user:
                cursor.execute("SELECT COUNT(*) as cnt FROM mysql.db WHERE User = %s AND Host = %s", (db_user, host))
                remaining = (cursor.fetchone() or {}).get('cnt', 0)
                if role == 'user' and remaining > 0 and not db_user.startswith(f"{username}_"):
                    msg += " Account kept because it still has privileges on other databases."
                else:
                    cursor.execute(f"DROP USER IF EXISTS '{user_sql_esc}'@'{host_sql_esc}'")
                    msg += f" (User '{db_user}'@'{host}' permanently deleted from MySQL)."

            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        return True, msg
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()


def delete_mysql_user(db_user, host, role='admin', username=None):
    """Permanently deletes a MySQL user account and its database privileges."""
    if _is_system_user(db_user):
        return False, f"Protected system account '{db_user}' cannot be deleted."

    host = (host or 'localhost').strip()
    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cursor:
            if role == 'user':
                if not _user_can_manage_db_user(cursor, username, db_user, host):
                    return False, "Access denied: you cannot delete this database user."
            user_sql_esc, host_sql_esc = _format_user_id_host(db_user, host)
            cursor.execute(f"DROP USER IF EXISTS '{user_sql_esc}'@'{host_sql_esc}'")
            cursor.execute("FLUSH PRIVILEGES")
        conn.commit()
        return True, f"User '{db_user}'@'{host}' permanently deleted from MySQL."
    except pymysql.MySQLError as e:
        return False, f"Database error: {str(e)}"
    finally:
        conn.close()


def _is_supported_import_filename(filename):
    low = (filename or '').lower()
    return any(low.endswith(ext) for ext in ALLOWED_IMPORT_EXTENSIONS)


def resolve_import_source_path(server_path, role='admin', username=None):
    """Validate and resolve a server-side SQL/archive import path within tenant boundaries."""
    raw = (server_path or '').strip()
    if not raw:
        return False, None, "Server file path is required."
    if not _is_supported_import_filename(raw):
        return False, None, "Unsupported file format. Allowed: .sql, .sql.gz, .gz, .zip."

    if role == 'user':
        if not username:
            return False, None, "Access denied."
        home_root = os.path.realpath(f"/home/{username}")
        candidate = raw if raw.startswith('/') else os.path.join(home_root, raw.lstrip('/'))
        real_target = os.path.realpath(candidate)
        if os.path.commonpath([home_root, real_target]) != home_root or real_target == home_root:
            return False, None, f"Access denied: file must reside inside /home/{username}."
    else:
        real_target = os.path.realpath(raw)

    if not os.path.isfile(real_target):
        return False, None, f"File not found: {real_target}"
    return True, real_target, ""


def list_importable_home_files(username, max_files=50):
    """Scan /home/<username> (shallow) for .sql/.sql.gz/.gz/.zip dumps for quick selection."""
    if not username:
        return []
    home_root = os.path.realpath(f"/home/{username}")
    if not os.path.isdir(home_root):
        return []

    found = []
    skip_dirs = {'node_modules', '.git', 'vendor', '.next', '.npm', '.cache'}
    for dirpath, dirnames, filenames in os.walk(home_root):
        rel_dir = os.path.relpath(dirpath, home_root)
        depth = 0 if rel_dir == '.' else rel_dir.count(os.sep) + 1
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs and depth < 3]
        for fname in sorted(filenames):
            if _is_supported_import_filename(fname):
                full_path = os.path.join(dirpath, fname)
                if os.path.islink(full_path):
                    continue
                try:
                    sz = os.path.getsize(full_path)
                except OSError:
                    sz = 0
                found.append({
                    'path': full_path,
                    'rel_path': os.path.relpath(full_path, home_root),
                    'size_bytes': sz,
                })
                if len(found) >= max_files:
                    return found
    return found


def _create_mysql_defaults_file():
    """Write temporary 0600 MySQL option file so credentials are never passed on CLI argv."""
    password, sock = _get_mysql_root_credentials()
    fd, cnf_path = tempfile.mkstemp(prefix='lite_mysql_', suffix='.cnf')
    lines = ['[client]', 'user=root']
    if password:
        escaped_pw = password.replace('\\', '\\\\').replace('"', '\\"')
        lines.append(f'password="{escaped_pw}"')
    if sock:
        lines.append(f'socket={sock}')
    else:
        lines.append('host=localhost')
    with os.fdopen(fd, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.chmod(cnf_path, 0o600)
    return cnf_path


def _extract_single_zip_sql_member(zip_path):
    """Return the validated single .sql archive member name inside zip_path."""
    with zipfile.ZipFile(zip_path, 'r') as zf:
        sql_members = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            if os.path.isabs(info.filename) or '..' in info.filename.replace('\\', '/').split('/'):
                raise ValueError(f"Unsafe zip member path: {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"Symlink entries are not allowed in import zip: {info.filename}")
            if info.filename.lower().endswith('.sql'):
                sql_members.append(info.filename)
    if not sql_members:
        raise ValueError("No .sql file found inside the ZIP archive.")
    if len(sql_members) > 1:
        raise ValueError(f"ZIP archive contains multiple .sql files ({', '.join(sql_members[:4])}). Upload a single .sql or .sql.gz file.")
    return sql_members[0]


def _stream_source_to_mysql(source_path, mysql_stdin, disable_fk=False):
    """Stream .sql, .gz, or .zip SQL payload directly into mysql stdin without loading into RAM."""
    if disable_fk:
        mysql_stdin.write(b"SET FOREIGN_KEY_CHECKS=0;\n")

    low = source_path.lower()
    if low.endswith('.gz'):
        with gzip.open(source_path, 'rb') as gz_f:
            shutil.copyfileobj(gz_f, mysql_stdin, length=1024 * 1024)
    elif low.endswith('.zip'):
        member = _extract_single_zip_sql_member(source_path)
        with zipfile.ZipFile(source_path, 'r') as zf, zf.open(member, 'r') as mf:
            shutil.copyfileobj(mf, mysql_stdin, length=1024 * 1024)
    else:
        with open(source_path, 'rb') as sql_f:
            shutil.copyfileobj(sql_f, mysql_stdin, length=1024 * 1024)

    if disable_fk:
        mysql_stdin.write(b"\nSET FOREIGN_KEY_CHECKS=1;\n")
    mysql_stdin.flush()


def import_database_file(
    db_name,
    source_path,
    role='admin',
    username=None,
    continue_on_error=False,
    disable_fk=False,
    cleanup_source=False,
):
    """Stream a .sql, .sql.gz, or .zip SQL dump into `db_name` using native `mysql` CLI."""
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            if cleanup_source and source_path and os.path.exists(source_path):
                try:
                    os.remove(source_path)
                except OSError:
                    pass
            return False, "Access denied: you do not own the target database."

    if not os.path.isfile(source_path):
        return False, f"Import file not found: {source_path}"

    mysql_bin = shutil.which('mysql') or shutil.which('mariadb')
    if not mysql_bin:
        return False, "MySQL/MariaDB client binary ('mysql') is not installed on the server."

    cnf_path = None
    try:
        conn = get_mysql_connection()
        if not conn:
            return False, "Could not connect to database server."
        try:
            with conn.cursor() as cursor:
                cursor.execute("SHOW DATABASES LIKE %s", (db_name,))
                if not cursor.fetchone():
                    return False, f"Target database '{db_name}' does not exist."
        finally:
            conn.close()

        cnf_path = _create_mysql_defaults_file()
        cmd = [
            mysql_bin,
            f"--defaults-extra-file={cnf_path}",
            "--max-allowed-packet=512M",
            "--default-character-set=utf8mb4",
        ]
        if continue_on_error:
            cmd.append("--force")
        cmd.append(db_name)

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stream_err = None
        try:
            _stream_source_to_mysql(source_path, proc.stdin, disable_fk=disable_fk)
        except Exception as exc:
            stream_err = str(exc)
            try:
                proc.kill()
            except OSError:
                pass
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                proc.stdin = None

        _, stderr_bytes = proc.communicate()
        stderr_txt = (stderr_bytes or b'').decode('utf-8', errors='replace').strip()
        # Strip deprecation/password notices if non-fatal
        err_lines = [
            ln for ln in stderr_txt.splitlines()
            if ln.strip() and not ln.strip().startswith("mysql: [Warning]")
        ]
        clean_err = "\n".join(err_lines[:15])

        if stream_err:
            return False, f"Import stream failed: {stream_err}"
        if proc.returncode != 0:
            return False, f"MySQL import failed: {clean_err or stderr_txt or f'exit code {proc.returncode}'}"

        msg = f"Database '{db_name}' imported successfully from '{os.path.basename(source_path)}'."
        if continue_on_error and clean_err:
            msg += f" (Completed with skipped SQL warnings: {clean_err[:300]})"
        return True, msg
    except Exception as exc:
        return False, f"Import error: {str(exc)}"
    finally:
        if cnf_path and os.path.exists(cnf_path):
            try:
                os.remove(cnf_path)
            except OSError:
                pass
        if cleanup_source and source_path and os.path.exists(source_path):
            try:
                os.remove(source_path)
            except OSError:
                pass


def _prune_old_import_jobs(max_jobs=30):
    if len(_IMPORT_JOBS) <= max_jobs:
        return
    ordered = sorted(_IMPORT_JOBS.items(), key=lambda kv: kv[1].get('started_at', 0))
    for jid, meta in ordered[:len(_IMPORT_JOBS) - max_jobs]:
        if meta.get('status') != 'running':
            _IMPORT_JOBS.pop(jid, None)


def start_database_import_job(
    db_name,
    source_path,
    display_name=None,
    role='admin',
    username=None,
    continue_on_error=False,
    disable_fk=False,
    cleanup_source=False,
):
    """Launch a streamed DB import in a background thread and return job_id for live polling."""
    if role == 'user' and (not username or db_name not in _get_user_owned_databases(username)):
        if cleanup_source and source_path and os.path.exists(source_path):
            try:
                os.remove(source_path)
            except OSError:
                pass
        return False, None, "Access denied: you do not own the target database."

    try:
        file_size = os.path.getsize(source_path)
    except OSError:
        file_size = 0

    job_id = uuid.uuid4().hex[:12]
    owner_key = username if role == 'user' else 'admin'
    job = {
        'id': job_id,
        'owner': owner_key,
        'db_name': db_name,
        'filename': display_name or os.path.basename(source_path),
        'file_size': file_size,
        'status': 'running',
        'message': 'Streaming SQL statements into MySQL/MariaDB...',
        'started_at': time.time(),
        'finished_at': None,
        'elapsed_sec': 0.0,
    }
    with _IMPORT_JOBS_LOCK:
        _prune_old_import_jobs()
        _IMPORT_JOBS[job_id] = job

    def _worker():
        ok, msg = import_database_file(
            db_name=db_name,
            source_path=source_path,
            role=role,
            username=username,
            continue_on_error=continue_on_error,
            disable_fk=disable_fk,
            cleanup_source=cleanup_source,
        )
        with _IMPORT_JOBS_LOCK:
            j = _IMPORT_JOBS.get(job_id)
            if j:
                now = time.time()
                j['status'] = 'completed' if ok else 'failed'
                j['message'] = msg
                j['finished_at'] = now
                j['elapsed_sec'] = round(now - j['started_at'], 1)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return True, job_id, "Database import started."


def get_import_job_status(job_id, role='admin', username=None):
    """Return job dict if authorized, or None."""
    with _IMPORT_JOBS_LOCK:
        job = _IMPORT_JOBS.get(job_id)
        if not job:
            return None
        if role == 'user' and job.get('owner') != username:
            return None
        snap = dict(job)
        if snap['status'] == 'running':
            snap['elapsed_sec'] = round(time.time() - snap['started_at'], 1)
        return snap


def setup_phpmyadmin_signon():
    """Cleans up any previous phpMyAdmin signon configuration to allow manual login."""
    try:
        sso_config = '/etc/phpmyadmin/conf.d/cpanel_signon.php'
        if os.path.exists(sso_config):
            os.remove(sso_config)

        basedir_conf = '/etc/apache2/conf-available/cpanel-pma-basedir.conf'
        if os.path.exists(basedir_conf):
            subprocess.run(['a2disconf', 'cpanel-pma-basedir'], capture_output=True)
            os.remove(basedir_conf)
            subprocess.run(['systemctl', 'reload', 'apache2'], capture_output=True)

        login_script = '/usr/share/phpmyadmin/phpmyadmin_login.php'
        if os.path.exists(login_script):
            os.remove(login_script)

        token_dir = '/var/lib/cpanel_tokens'
        if os.path.exists(token_dir):
            shutil.rmtree(token_dir)

        return True, "Signon features removed."
    except Exception as e:
        return False, f"Error during cleanup: {str(e)}"
