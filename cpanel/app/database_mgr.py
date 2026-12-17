import fcntl
import gzip
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
import pymysql
from hosting_mgr import (
    _get_conn as _get_hosting_conn,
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

        try:
            _cleanup_db_slowlog_state(db_name, owner=owner)
        except Exception:
            pass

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


# ---------------------------------------------------------------------------
# MySQL / MariaDB Slow Query Log (log_output = FILE) & Per-DB Splitter
# ---------------------------------------------------------------------------

_BASE_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if os.geteuid() == 0:
    MYSQL_SLOWLOG_DATA_DIR = '/var/lib/lite-cpanel'
    ADMIN_MYSQL_SLOWLOG_DIR = '/var/log/lite-cpanel/mysql_slowlogs'
else:
    MYSQL_SLOWLOG_DATA_DIR = os.path.join(_BASE_APP_DIR, 'data')
    ADMIN_MYSQL_SLOWLOG_DIR = os.path.join(_BASE_APP_DIR, 'data', 'mysql_slowlogs')

MYSQL_DEFAULT_SLOWLOG_FILE = '/var/log/mysql/mariadb-slow.log'
MYSQL_SLOWLOG_STATE_FILE = os.path.join(MYSQL_SLOWLOG_DATA_DIR, 'mysql_slowlog_state.json')
MYSQL_SLOWLOG_LOCK_FILE = os.path.join(MYSQL_SLOWLOG_DATA_DIR, 'mysql_slowlog_sync.lock')
MYSQL_SLOWLOG_CRON_FILE = '/etc/cron.d/lite-cpanel-mysql-slowlog'
_SAFE_DB_RE = re.compile(r'^[A-Za-z0-9_$-]{1,64}$')
_SCHEMA_RE = re.compile(r'\bSchema:\s*([A-Za-z0-9_$-]+)')
_USE_DB_RE = re.compile(r'^\s*USE\s+`?([A-Za-z0-9_$-]+)`?\s*;', re.IGNORECASE)
_USER_HOST_RE = re.compile(r'^#\s*User@Host:\s*([^\[\s@]+)')


def _get_mysql_dropin_cnf_path():
    if os.path.isdir('/etc/mysql/mariadb.conf.d'):
        return '/etc/mysql/mariadb.conf.d/99-lite-cpanel-slowlog.cnf'
    if os.path.isdir('/etc/mysql/conf.d'):
        return '/etc/mysql/conf.d/99-lite-cpanel-slowlog.cnf'
    return '/etc/mysql/mariadb.conf.d/99-lite-cpanel-slowlog.cnf'


def _ensure_mysql_slowlog_table():
    conn = _get_hosting_conn()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mysql_slowlog_dbs (
                db_name TEXT PRIMARY KEY,
                enabled INTEGER DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _resolve_db_slowlog_owner_and_path(db_name, owner=None):
    """Return (owner_username_or_None, validated_log_path) for a database."""
    if not db_name or not _SAFE_DB_RE.match(db_name):
        raise ValueError("Invalid database name.")

    if owner is None:
        owner = get_owner_of_resource('databases', db_name)
        if not owner:
            users_map = get_users()
            for uname in users_map:
                if db_name.startswith(f"{uname}_"):
                    owner = uname
                    break

    if owner:
        base_dir = os.path.abspath(f"/home/{owner}/tmp")
        log_path = os.path.abspath(os.path.join(base_dir, f"mysql-{db_name}-slow.log"))
    else:
        base_dir = os.path.abspath(ADMIN_MYSQL_SLOWLOG_DIR)
        log_path = os.path.abspath(os.path.join(base_dir, f"mysql-{db_name}-slow.log"))

    if os.path.commonpath([base_dir, log_path]) != base_dir:
        raise ValueError("Invalid slow log path.")
    if os.path.islink(log_path):
        raise ValueError("Refusing to access symlinked slow log file.")
    return owner, log_path


def _cleanup_db_slowlog_state(db_name, owner=None):
    _ensure_mysql_slowlog_table()
    conn = _get_hosting_conn()
    try:
        conn.execute("DELETE FROM mysql_slowlog_dbs WHERE db_name = ?", (db_name,))
        conn.commit()
    finally:
        conn.close()
    try:
        _, log_path = _resolve_db_slowlog_owner_and_path(db_name, owner=owner)
        if os.path.isfile(log_path):
            os.remove(log_path)
    except Exception:
        pass


def get_mysql_slowlog_global_status():
    """Query global MariaDB/MySQL slow_query_log runtime variables (log_output = FILE)."""
    status = {
        'online': False,
        'enabled': False,
        'slow_query_log_file': MYSQL_DEFAULT_SLOWLOG_FILE,
        'long_query_time': 2.0,
        'log_output': 'FILE',
        'log_queries_not_using_indexes': False,
        'file_exists': False,
        'file_size_mb': 0.0,
        'cron_installed': os.path.isfile(MYSQL_SLOWLOG_CRON_FILE),
    }
    conn = get_mysql_connection()
    if not conn:
        return status
    try:
        status['online'] = True
        with conn.cursor() as cur:
            cur.execute(
                "SHOW GLOBAL VARIABLES WHERE Variable_name IN "
                "('slow_query_log', 'slow_query_log_file', 'long_query_time', 'log_output', 'log_queries_not_using_indexes')"
            )
            vars_map = {r['Variable_name']: r['Value'] for r in cur.fetchall()}
        status['enabled'] = str(vars_map.get('slow_query_log', 'OFF')).upper() in ('ON', '1')
        log_file = vars_map.get('slow_query_log_file') or MYSQL_DEFAULT_SLOWLOG_FILE
        status['slow_query_log_file'] = log_file
        try:
            status['long_query_time'] = round(float(vars_map.get('long_query_time', 2.0)), 2)
        except (TypeError, ValueError):
            status['long_query_time'] = 2.0
        status['log_output'] = vars_map.get('log_output') or 'FILE'
        status['log_queries_not_using_indexes'] = str(
            vars_map.get('log_queries_not_using_indexes', 'OFF')
        ).upper() in ('ON', '1')

        if log_file and os.path.isfile(log_file):
            status['file_exists'] = True
            status['file_size_mb'] = round(os.path.getsize(log_file) / (1024.0 * 1024.0), 2)
        return status
    except Exception:
        return status
    finally:
        conn.close()


def _ensure_slowlog_cron(enabled):
    """Install or remove the 1-minute cron job that splits global slow log entries per database."""
    if os.geteuid() != 0:
        return
    if not enabled:
        if os.path.exists(MYSQL_SLOWLOG_CRON_FILE):
            try:
                os.remove(MYSQL_SLOWLOG_CRON_FILE)
            except OSError:
                pass
        return

    sync_script = os.path.join(_BASE_APP_DIR, 'run_mysql_slowlog_sync.py')
    py_bin = sys.executable or '/usr/bin/python3'
    content = (
        "# Managed by Lite-cPanel MySQL Slow Query Log Splitter\n"
        "SHELL=/bin/bash\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        f"* * * * * root {py_bin} {sync_script} >/dev/null 2>&1\n"
    )
    os.makedirs(os.path.dirname(MYSQL_SLOWLOG_CRON_FILE), exist_ok=True)
    with open(MYSQL_SLOWLOG_CRON_FILE, 'w', encoding='utf-8') as f:
        f.write(content)
    os.chmod(MYSQL_SLOWLOG_CRON_FILE, 0o644)


def set_mysql_slowlog_global(enabled, long_query_time=2.0, log_queries_not_using_indexes=False):
    """Enable/disable global MariaDB slow_query_log with log_output=FILE and persist drop-in cnf."""
    try:
        lqt = float(long_query_time)
    except (TypeError, ValueError):
        return False, "Long query time must be a valid number of seconds (0.1 - 600)."
    if lqt < 0.1 or lqt > 600.0:
        return False, "Long query time must be between 0.1 and 600 seconds."

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to MySQL/MariaDB server."

    log_file = MYSQL_DEFAULT_SLOWLOG_FILE
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW GLOBAL VARIABLES LIKE 'slow_query_log_file'")
            row = cur.fetchone()
            if row and row.get('Value'):
                cand = row['Value'].strip()
                if cand.startswith('/var/log/'):
                    log_file = cand

        # Ensure slow log directory and file are owned by mysql so mysqld can write
        log_dir = os.path.dirname(log_file)
        os.makedirs(log_dir, mode=0o750, exist_ok=True)
        if not os.path.exists(log_file):
            with open(log_file, 'a', encoding='utf-8'):
                pass
        if os.geteuid() == 0:
            try:
                mpw = pwd.getpwnam('mysql')
                os.chown(log_file, mpw.pw_uid, mpw.pw_gid)
                os.chmod(log_file, 0o640)
            except KeyError:
                pass

        with conn.cursor() as cur:
            cur.execute("SET GLOBAL log_output = 'FILE'")
            cur.execute("SET GLOBAL slow_query_log_file = %s", (log_file,))
            cur.execute("SET GLOBAL long_query_time = %s", (lqt,))
            cur.execute(
                "SET GLOBAL log_queries_not_using_indexes = %s",
                (1 if log_queries_not_using_indexes else 0,),
            )
            cur.execute("SET GLOBAL slow_query_log = %s", (1 if enabled else 0,))
        conn.commit()
    except pymysql.MySQLError as exc:
        return False, f"Failed to update MySQL global slow log settings: {exc}"
    finally:
        conn.close()

    # Persist across MariaDB restarts via drop-in config
    cnf_path = _get_mysql_dropin_cnf_path()
    try:
        os.makedirs(os.path.dirname(cnf_path), exist_ok=True)
        cnf_lines = [
            "# Managed by Lite-cPanel MySQL Slow Query Log Manager",
            "[mysqld]",
            f"slow_query_log = {1 if enabled else 0}",
            f"slow_query_log_file = {log_file}",
            f"long_query_time = {lqt}",
            "log_output = FILE",
            f"log_queries_not_using_indexes = {1 if log_queries_not_using_indexes else 0}",
        ]
        with open(cnf_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(cnf_lines) + '\n')
        os.chmod(cnf_path, 0o644)
    except OSError as exc:
        return False, f"Updated runtime MySQL settings, but failed saving {cnf_path}: {exc}"

    _ensure_slowlog_cron(bool(enabled))
    state = f"enabled (log_output=FILE, threshold={lqt}s)" if enabled else "disabled"
    return True, f"Global MySQL slow query log {state}."


def _build_db_owner_and_user_maps():
    """Return (db_to_owner, mysql_user_to_dbs) maps for routing slow log entries."""
    db_to_owner = {}
    users_map = get_users()
    for uname, udata in users_map.items():
        for db in udata.get('databases', []) or []:
            db_to_owner[db] = uname

    all_dbs = get_databases()
    for db in all_dbs:
        if db not in db_to_owner:
            for uname in users_map:
                if db.startswith(f"{uname}_"):
                    db_to_owner[db] = uname
                    break
            else:
                db_to_owner[db] = None

    user_to_dbs = {}
    conn = get_mysql_connection()
    if conn:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT DISTINCT User, Db FROM mysql.db")
                for row in cur.fetchall():
                    u = (row.get('User') or '').strip()
                    d = (row.get('Db') or '').strip()
                    if u and d and not _is_system_user(u) and d in db_to_owner:
                        user_to_dbs.setdefault(u, set()).add(d)
        except Exception:
            pass
        finally:
            conn.close()

    return db_to_owner, user_to_dbs


def _parse_slowlog_blocks(chunk_text):
    """Split raw MySQL/MariaDB FILE slow query log chunk into individual entry blocks."""
    blocks = []
    cur = []
    saw_user_in_cur = False

    for line in chunk_text.splitlines(keepends=True):
        # Skip mysqld startup banner header lines
        if (
            line.startswith('/')
            or line.startswith('Tcp port:')
            or line.startswith('Time                 Id')
        ):
            continue

        if line.startswith('# Time:'):
            if cur:
                blocks.append(''.join(cur))
            cur = [line]
            saw_user_in_cur = False
        elif line.startswith('# User@Host:'):
            if cur and saw_user_in_cur:
                blocks.append(''.join(cur))
                cur = [line]
            else:
                cur.append(line)
            saw_user_in_cur = True
        else:
            if cur or line.strip():
                cur.append(line)

    if cur and any(ln.strip() for ln in cur):
        blocks.append(''.join(cur))
    return blocks


def _detect_block_db(block_text, db_to_owner, user_to_dbs):
    """Determine the target database name for a single slow log entry block."""
    schema_m = _SCHEMA_RE.search(block_text)
    if schema_m:
        cand = schema_m.group(1)
        if cand in db_to_owner:
            return cand

    user_m = None
    for line in block_text.splitlines():
        um = _USE_DB_RE.match(line)
        if um:
            cand = um.group(1)
            if cand in db_to_owner:
                return cand
        if user_m is None:
            uh = _USER_HOST_RE.match(line)
            if uh:
                user_m = uh.group(1)

    if user_m and user_m in user_to_dbs:
        dbs = user_to_dbs[user_m]
        if len(dbs) == 1:
            return next(iter(dbs))
    return None


def sync_mysql_slow_logs():
    """Incrementally read new entries from global slow_query_log_file and append to enabled per-DB logs."""
    _ensure_mysql_slowlog_table()
    os.makedirs(MYSQL_SLOWLOG_DATA_DIR, mode=0o700, exist_ok=True)

    lock_f = open(MYSQL_SLOWLOG_LOCK_FILE, 'w', encoding='utf-8')
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        status = get_mysql_slowlog_global_status()
        global_log_file = status.get('slow_query_log_file') or MYSQL_DEFAULT_SLOWLOG_FILE
        if not os.path.isfile(global_log_file):
            return True, 0, "Global slow query log file does not exist yet."

        # Load enabled per-DB slowlog set
        hconn = _get_hosting_conn()
        try:
            enabled_dbs = {
                r['db_name']
                for r in hconn.execute("SELECT db_name FROM mysql_slowlog_dbs WHERE enabled = 1").fetchall()
            }
        finally:
            hconn.close()

        state = {'path': global_log_file, 'inode': 0, 'offset': 0}
        if os.path.isfile(MYSQL_SLOWLOG_STATE_FILE):
            try:
                with open(MYSQL_SLOWLOG_STATE_FILE, 'r', encoding='utf-8') as sf:
                    loaded = json.load(sf)
                if isinstance(loaded, dict):
                    state.update(loaded)
            except Exception:
                pass

        st = os.stat(global_log_file)
        if state.get('path') != global_log_file or state.get('inode') != st.st_ino or st.st_size < state.get('offset', 0):
            offset = 0
        else:
            offset = int(state.get('offset', 0))

        if st.st_size <= offset:
            return True, 0, "No new slow queries."

        with open(global_log_file, 'rb') as lf:
            lf.seek(offset)
            raw_bytes = lf.read()

        # Only consume up to the last complete newline so partial lines aren't split mid-write
        last_nl = raw_bytes.rfind(b'\n')
        if last_nl == -1:
            return True, 0, "No complete log lines yet."

        consumable = raw_bytes[: last_nl + 1]
        new_offset = offset + len(consumable)
        chunk_text = consumable.decode('utf-8', errors='replace')

        written_count = 0
        if enabled_dbs:
            db_to_owner, user_to_dbs = _build_db_owner_and_user_maps()
            blocks = _parse_slowlog_blocks(chunk_text)
            per_db_chunks = {}
            for blk in blocks:
                target_db = _detect_block_db(blk, db_to_owner, user_to_dbs)
                if target_db and target_db in enabled_dbs:
                    per_db_chunks.setdefault(target_db, []).append(blk)

            for db_name, blk_list in per_db_chunks.items():
                owner = db_to_owner.get(db_name)
                try:
                    _, dst_path = _resolve_db_slowlog_owner_and_path(db_name, owner=owner)
                except ValueError:
                    continue
                os.makedirs(os.path.dirname(dst_path), exist_ok=True)
                with open(dst_path, 'a', encoding='utf-8') as out_f:
                    for b in blk_list:
                        out_f.write(b if b.endswith('\n') else b + '\n')
                        written_count += 1
                if os.geteuid() == 0:
                    try:
                        if owner:
                            pw = pwd.getpwnam(owner)
                            os.chown(os.path.dirname(dst_path), pw.pw_uid, pw.pw_gid)
                            os.chown(dst_path, pw.pw_uid, pw.pw_gid)
                        os.chmod(dst_path, 0o640)
                    except (KeyError, OSError):
                        pass

        with open(MYSQL_SLOWLOG_STATE_FILE, 'w', encoding='utf-8') as sf:
            json.dump({'path': global_log_file, 'inode': st.st_ino, 'offset': new_offset}, sf)
        if os.geteuid() == 0:
            os.chmod(MYSQL_SLOWLOG_STATE_FILE, 0o600)

        return True, written_count, f"Synced {written_count} slow query entry(ies)."
    finally:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        lock_f.close()


def clear_global_mysql_slowlog():
    """Sync remaining entries, truncate the global slow log file, and run FLUSH SLOW LOGS."""
    sync_mysql_slow_logs()
    status = get_mysql_slowlog_global_status()
    log_file = status.get('slow_query_log_file') or MYSQL_DEFAULT_SLOWLOG_FILE
    if os.path.isfile(log_file):
        with open(log_file, 'w', encoding='utf-8'):
            pass
    if os.path.isfile(MYSQL_SLOWLOG_STATE_FILE):
        try:
            st = os.stat(log_file) if os.path.exists(log_file) else None
            with open(MYSQL_SLOWLOG_STATE_FILE, 'w', encoding='utf-8') as sf:
                json.dump({'path': log_file, 'inode': st.st_ino if st else 0, 'offset': 0}, sf)
        except OSError:
            pass
    conn = get_mysql_connection()
    if conn:
        try:
            with conn.cursor() as cur:
                cur.execute("FLUSH SLOW LOGS")
            conn.commit()
        except Exception:
            pass
        finally:
            conn.close()
    return True, f"Cleared global MySQL slow query log ({log_file})."


def get_mysql_slowlog_db_list(role='admin', username=None):
    """Return per-database slow log status and file paths scoped by role/username."""
    _ensure_mysql_slowlog_table()
    all_dbs = get_databases()
    if role == 'user' and username:
        owned = set(_get_user_owned_databases(username))
        target_dbs = [d for d in all_dbs if d in owned]
    else:
        target_dbs = all_dbs

    hconn = _get_hosting_conn()
    try:
        enabled_map = {
            r['db_name']: bool(r['enabled'])
            for r in hconn.execute("SELECT db_name, enabled FROM mysql_slowlog_dbs").fetchall()
        }
    finally:
        hconn.close()

    items = []
    for db in sorted(target_dbs):
        try:
            owner, log_path = _resolve_db_slowlog_owner_and_path(db)
        except ValueError:
            continue
        exists = os.path.isfile(log_path)
        size_kb = round(os.path.getsize(log_path) / 1024.0, 1) if exists else 0.0
        items.append({
            'db_name': db,
            'owner': owner or 'admin',
            'enabled': enabled_map.get(db, False),
            'log_path': log_path,
            'exists': exists,
            'size_kb': size_kb,
        })
    return items


def set_db_slowlog_enabled(db_name, enabled, role='admin', username=None):
    """Enable or disable per-database MySQL slow log routing for db_name."""
    if not db_name or not _SAFE_DB_RE.match(db_name):
        return False, "Invalid database name."
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "Access denied: you do not own this database."

    _ensure_mysql_slowlog_table()
    owner, log_path = _resolve_db_slowlog_owner_and_path(db_name)

    hconn = _get_hosting_conn()
    try:
        hconn.execute(
            """
            INSERT INTO mysql_slowlog_dbs (db_name, enabled, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(db_name) DO UPDATE SET
                enabled = excluded.enabled,
                updated_at = CURRENT_TIMESTAMP
            """,
            (db_name, 1 if enabled else 0),
        )
        hconn.commit()
    finally:
        hconn.close()

    if enabled:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        if not os.path.exists(log_path):
            with open(log_path, 'a', encoding='utf-8'):
                pass
        if os.geteuid() == 0:
            try:
                if owner:
                    pw = pwd.getpwnam(owner)
                    os.chown(os.path.dirname(log_path), pw.pw_uid, pw.pw_gid)
                    os.chown(log_path, pw.pw_uid, pw.pw_gid)
                os.chmod(log_path, 0o640)
            except (KeyError, OSError):
                pass
        sync_mysql_slow_logs()

    return True, f"Slow query log {'enabled' if enabled else 'disabled'} for database '{db_name}' ({log_path})."


def read_db_slowlog(db_name, role='admin', username=None, max_lines=300):
    """Sync new global slow entries and return (ok, content, log_path) for db_name."""
    if not db_name or not _SAFE_DB_RE.match(db_name):
        return False, "Invalid database name.", ""
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "Access denied: you do not own this database.", ""

    try:
        sync_mysql_slow_logs()
    except Exception:
        pass

    try:
        _, log_path = _resolve_db_slowlog_owner_and_path(db_name)
    except ValueError as exc:
        return False, str(exc), ""

    if not os.path.isfile(log_path):
        return True, "(Slow query log file does not exist yet — enable logging for this database and run slow queries.)", log_path
    try:
        with open(log_path, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
        content = ''.join(lines[-max_lines:])
        return True, content or "(Slow query log file is empty — no slow queries recorded for this database yet.)", log_path
    except OSError as exc:
        return False, f"Unable to read slow query log: {exc}", log_path


def clear_db_slowlog(db_name, role='admin', username=None):
    """Truncate a per-database MySQL slow query log file safely."""
    if not db_name or not _SAFE_DB_RE.match(db_name):
        return False, "Invalid database name."
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "Access denied: you do not own this database."

    try:
        _, log_path = _resolve_db_slowlog_owner_and_path(db_name)
    except ValueError as exc:
        return False, str(exc)

    if not os.path.exists(log_path):
        return True, f"Slow query log for '{db_name}' is already empty."
    try:
        with open(log_path, 'w', encoding='utf-8'):
            pass
        return True, f"Cleared MySQL slow query log for '{db_name}'."
    except OSError as exc:
        return False, f"Failed to clear slow query log: {exc}"


def resolve_db_slowlog_download_path(db_name, role='admin', username=None):
    """Sync and validate a per-DB slow log file path for download."""
    if not db_name or not _SAFE_DB_RE.match(db_name):
        return False, "", "Invalid database name."
    if role == 'user':
        if not username or db_name not in _get_user_owned_databases(username):
            return False, "", "Access denied: you do not own this database."
    try:
        sync_mysql_slow_logs()
    except Exception:
        pass
    try:
        _, log_path = _resolve_db_slowlog_owner_and_path(db_name)
    except ValueError as exc:
        return False, "", str(exc)
    if not os.path.isfile(log_path):
        return False, "", f"Slow query log file does not exist yet for '{db_name}'."
    return True, log_path, "OK"


def _row_belongs_to_user(row, owned_dbs, owned_mysql_users):
    """Return True if a SHOW FULL PROCESSLIST row belongs to the shared hosting user."""
    row_db = (row.get('db') or '').strip()
    row_user = (row.get('User') or '').strip()
    if row_user.lower() in {'system user', 'event_scheduler'} or _is_system_user(row_user):
        return False
    if row_db and row_db in owned_dbs:
        return True
    if row_user and row_user in owned_mysql_users:
        return True
    return False


def get_mysql_live_processlist(role='admin', username=None, include_sleep=True):
    """Return live MySQL/MariaDB server stats, active/sleeping processlist, and connection counts."""
    result = {
        'online': False,
        'summary': {
            'threads_connected': 0,
            'threads_running': 0,
            'max_connections': 0,
            'slow_queries': 0,
            'queries_per_sec': 0.0,
            'uptime_sec': 0,
            'uptime_human': '0s',
            'visible_connections': 0,
            'active_queries': 0,
        },
        'processes': [],
        'by_user': [],
        'by_db': [],
    }
    conn = get_mysql_connection()
    if not conn:
        return result

    try:
        owned_dbs = set()
        owned_mysql_users = set()
        if role == 'user' and username:
            owned_dbs = set(_get_user_owned_databases(username))
            owned_mysql_users = set(get_all_mysql_users(role='user', username=username))

        with conn.cursor() as cur:
            cur.execute(
                "SHOW GLOBAL STATUS WHERE Variable_name IN "
                "('Threads_connected', 'Threads_running', 'Slow_queries', 'Queries', 'Uptime')"
            )
            st_map = {r['Variable_name']: r['Value'] for r in cur.fetchall()}
            cur.execute("SHOW GLOBAL VARIABLES LIKE 'max_connections'")
            mc_row = cur.fetchone()
            cur.execute("SHOW FULL PROCESSLIST")
            raw_procs = cur.fetchall() or []

        uptime_sec = int(st_map.get('Uptime', 0) or 0)
        queries = int(st_map.get('Queries', 0) or 0)
        if uptime_sec >= 86400:
            up_h = f"{uptime_sec / 86400.0:.1f}d"
        elif uptime_sec >= 3600:
            up_h = f"{uptime_sec / 3600.0:.1f}h"
        elif uptime_sec >= 60:
            up_h = f"{uptime_sec // 60}m"
        else:
            up_h = f"{uptime_sec}s"

        result['online'] = True
        result['summary'].update({
            'threads_connected': int(st_map.get('Threads_connected', 0) or 0),
            'threads_running': int(st_map.get('Threads_running', 0) or 0),
            'max_connections': int(mc_row['Value']) if mc_row and mc_row.get('Value') else 0,
            'slow_queries': int(st_map.get('Slow_queries', 0) or 0),
            'queries_per_sec': round(queries / uptime_sec, 3) if uptime_sec > 0 else 0.0,
            'uptime_sec': uptime_sec,
            'uptime_human': up_h,
        })

        user_counts = {}
        db_counts = {}
        processes = []
        active_count = 0

        for row in raw_procs:
            if role == 'user' and not _row_belongs_to_user(row, owned_dbs, owned_mysql_users):
                continue
            cmd = (row.get('Command') or '').strip()
            info_txt = row.get('Info')
            if isinstance(info_txt, bytes):
                info_txt = info_txt.decode('utf-8', errors='replace')
            info_txt = (info_txt or '').strip()

            # Exclude our own SHOW FULL PROCESSLIST query
            if info_txt.upper() == 'SHOW FULL PROCESSLIST':
                continue

            u_name = (row.get('User') or '').strip()
            db_name = (row.get('db') or '').strip() or '-'
            user_counts[u_name] = user_counts.get(u_name, 0) + 1
            db_counts[db_name] = db_counts.get(db_name, 0) + 1
            if cmd != 'Sleep':
                active_count += 1

            if not include_sleep and cmd == 'Sleep':
                continue

            is_system_proc = (
                u_name.lower() in {'system user', 'event_scheduler'}
                or _is_system_user(u_name)
            )
            processes.append({
                'id': int(row.get('Id') or 0),
                'user': u_name,
                'host': (row.get('Host') or '').strip(),
                'db': db_name,
                'command': cmd,
                'time': int(row.get('Time') or 0),
                'state': (row.get('State') or '').strip(),
                'info': info_txt,
                'killable': not is_system_proc,
            })

        processes.sort(key=lambda p: (0 if p['command'] != 'Sleep' else 1, -p['time'], p['id']))
        result['processes'] = processes
        result['summary']['visible_connections'] = sum(user_counts.values())
        result['summary']['active_queries'] = active_count
        result['by_user'] = sorted(
            [{'name': k, 'count': v} for k, v in user_counts.items()],
            key=lambda x: x['count'],
            reverse=True,
        )
        result['by_db'] = sorted(
            [{'name': k, 'count': v} for k, v in db_counts.items() if k != '-'],
            key=lambda x: x['count'],
            reverse=True,
        )
        return result
    except Exception:
        return result
    finally:
        conn.close()


def kill_mysql_process(process_id, mode='query', role='admin', username=None):
    """Terminate an active MySQL query (KILL QUERY) or connection (KILL) with RBAC checks."""
    try:
        pid = int(process_id)
    except (TypeError, ValueError):
        return False, "Invalid MySQL thread ID."
    if pid <= 0:
        return False, "Invalid MySQL thread ID."
    if mode not in ('query', 'connection'):
        return False, "Invalid kill mode."

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to database server."

    try:
        with conn.cursor() as cur:
            cur.execute("SHOW FULL PROCESSLIST")
            procs = cur.fetchall() or []
            target = next((r for r in procs if int(r.get('Id') or 0) == pid), None)
            if not target:
                return False, f"Process ID {pid} is no longer active."

            t_user = (target.get('User') or '').strip()
            if t_user.lower() in {'system user', 'event_scheduler'} or _is_system_user(t_user):
                return False, f"Refused to terminate protected system thread ({t_user})."

            if role == 'user':
                owned_dbs = set(_get_user_owned_databases(username))
                owned_mysql_users = set(get_all_mysql_users(role='user', username=username))
                if not _row_belongs_to_user(target, owned_dbs, owned_mysql_users):
                    return False, "Access denied: you cannot terminate another user's MySQL thread."

            if mode == 'query':
                cur.execute("KILL QUERY %s", (pid,))
            else:
                cur.execute("KILL %s", (pid,))
        conn.commit()
        action_lbl = "Query cancelled" if mode == 'query' else "Connection terminated"
        return True, f"{action_lbl} for thread ID {pid} (user: {t_user})."
    except pymysql.MySQLError as exc:
        return False, f"MySQL error: {exc}"
    finally:
        conn.close()
