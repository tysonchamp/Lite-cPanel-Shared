import ctypes
import ctypes.util
import hmac
import os
import pwd
import re
import subprocess
from functools import wraps
from flask import session, redirect, url_for, flash, request

try:
    import spwd
except ImportError:
    spwd = None

try:
    import crypt as _stdlib_crypt
except ImportError:
    _stdlib_crypt = None

SAFE_SYSTEM_USER_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$')
_SHADOW_FILE = '/etc/shadow'
_CRYPT_DATA_SIZE = 131072
_LIBCRYPT = None


def _load_libcrypt():
    """Load system libcrypt (libxcrypt/glibc) lazily with thread-safe crypt_r signature."""
    global _LIBCRYPT
    if _LIBCRYPT is not None:
        return _LIBCRYPT

    candidates = []
    found = ctypes.util.find_library('crypt')
    if found:
        candidates.append(found)
    candidates.extend(['libcrypt.so.1', 'libcrypt.so.2', 'libcrypt.so'])

    for lib_name in candidates:
        try:
            lib = ctypes.CDLL(lib_name)
            if hasattr(lib, 'crypt_r'):
                lib.crypt_r.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p]
                lib.crypt_r.restype = ctypes.c_char_p
                _LIBCRYPT = lib
                return lib
        except OSError:
            continue
    return None


def _get_shadow_password_hash(username):
    """Fetch a user's hashed password from shadow database without requiring removed spwd module."""
    if not username or not isinstance(username, str) or not SAFE_SYSTEM_USER_RE.match(username):
        raise KeyError(username)

    if spwd is not None:
        return spwd.getspnam(username).sp_pwdp

    # Direct /etc/shadow lookup (mirrors spwd.getspnam behavior, requires root read access)
    prefix = f"{username}:"
    with open(_SHADOW_FILE, 'r', encoding='utf-8', errors='replace') as fp:
        for line in fp:
            if line.startswith(prefix):
                fields = line.rstrip('\n').split(':', 2)
                if len(fields) >= 2:
                    return fields[1]

    # NSS fallback (e.g., if shadow entries are backed outside /etc/shadow)
    res = subprocess.run(
        ['getent', 'shadow', username],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    if res.returncode == 0 and res.stdout:
        fields = res.stdout.strip().split(':', 2)
        if len(fields) >= 2 and fields[0] == username:
            return fields[1]

    raise KeyError(f"getspnam(): name not found: {username!r}")


def _crypt_hash(password, setting):
    """Hash `password` against `setting` using thread-safe libcrypt crypt_r (or Python<=3.12 crypt)."""
    if not isinstance(password, str) or not isinstance(setting, str):
        return None
    if '\x00' in password or '\x00' in setting:
        return None

    lib = _load_libcrypt()
    if lib is not None:
        data_buf = ctypes.create_string_buffer(_CRYPT_DATA_SIZE)
        result = lib.crypt_r(password.encode('utf-8'), setting.encode('utf-8'), data_buf)
        if not result:
            return None
        return result.decode('utf-8', errors='strict')

    if _stdlib_crypt is not None:
        return _stdlib_crypt.crypt(password, setting)

    return None


def check_system_password(username, password):
    """
    Check if the provided username and password match a local system user (like root).
    Note: The script must run with root privileges to read /etc/shadow.
    Works across Python 3.8-3.12 (Ubuntu 24) and Python 3.13/3.14+ (Ubuntu 26).
    """
    try:
        # For development purposes, if running as a non-root user and we just want to test
        # We'll allow a fallback admin/password login or simply check if not root.
        if os.geteuid() != 0:
            if username == 'admin' and password == 'password':
                return True
            return False

        if not password or not isinstance(password, str):
            return False

        hashed_password = _get_shadow_password_hash(username)
        if not hashed_password or hashed_password.startswith(('!', '*')) or hashed_password == 'x':
            return False

        computed = _crypt_hash(password, hashed_password)
        if computed and hmac.compare_digest(computed, hashed_password):
            return True
    except (KeyError, PermissionError, FileNotFoundError, UnicodeDecodeError):
        pass
    except Exception:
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
