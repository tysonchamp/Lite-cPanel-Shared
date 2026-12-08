import os
import pwd
import re
import spwd
import crypt
import subprocess
from functools import wraps
from flask import session, redirect, url_for, flash, request

SAFE_SYSTEM_USER_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$')

def check_system_password(username, password):
    """
    Check if the provided username and password match a local system user (like root).
    Note: The script must run with root privileges to read /etc/shadow.
    """
    try:
        # For development purposes, if running as a non-root user and we just want to test
        # We'll allow a fallback admin/password login or simply check if not root.
        if os.geteuid() != 0:
            if username == 'admin' and password == 'password':
                return True
            return False

        # If running as root, authenticate against system users
        shadow_entry = spwd.getspnam(username)
        hashed_password = shadow_entry.sp_pwdp

        # crypt.crypt generates a hash using the same salt found in the hashed_password
        if crypt.crypt(password, hashed_password) == hashed_password:
            return True
    except KeyError:
        # User not found
        pass
    except PermissionError:
        # Cannot read shadow file
        pass

    return False


def change_system_password(username, new_password, current_password=None, verify_current=True, auth_username=None):
    """Verify current password (when requested) and update a Linux user's password via chpasswd."""
    if not username or not isinstance(username, str) or not SAFE_SYSTEM_USER_RE.match(username):
        return False, "Invalid username."

    if not new_password or not isinstance(new_password, str):
        return False, "New password is required."
    if any(ch in new_password for ch in ("\n", "\r", "\x00")):
        return False, "Password contains invalid control characters."
    if len(new_password) < 6:
        return False, "Password must be at least 6 characters long."

    if verify_current:
        verifier = auth_username or username
        if not current_password or not check_system_password(verifier, current_password):
            return False, "Current password is incorrect."

    if os.geteuid() != 0:
        return False, "System password updates require root privileges on the server."

    try:
        pwd.getpwnam(username)
    except KeyError:
        return False, f"System user '{username}' does not exist."

    try:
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
        return False, f"Failed to update password: {err}"
    except Exception as e:
        return False, f"Failed to update password: {str(e)}"

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return redirect(url_for('auth.login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'admin':
            flash('Admin access required.', 'danger')
            return redirect(url_for('dashboard.dashboard'))
        return f(*args, **kwargs)
    return decorated_function
