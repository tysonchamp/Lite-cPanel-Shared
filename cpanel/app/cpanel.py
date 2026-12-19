from flask import Flask
import os
import glob
import subprocess
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect
import logging

# Ensure consistent environment for PM2 and other system tools
if os.getuid() == 0:
    os.environ["HOME"] = "/root"
    os.environ["PM2_HOME"] = "/root/.pm2"

# Explicitly prioritize the user's working Node/PM2 path
paths = [
    "/root/.nvm/versions/node/v24.15.0/bin",
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"
]
nvm_node_paths = glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin"))
if nvm_node_paths:
    nvm_node_paths.sort(reverse=True)
    for p in nvm_node_paths:
        if p not in paths:
            paths.append(p)

os.environ["PATH"] = ":".join(paths) + ":" + os.environ.get("PATH", "")

# Auto-Resurrect PM2 processes on startup
try:
    from process_mgr import get_pm2_cmd, PM2_HOME
    env = os.environ.copy()
    env["PM2_HOME"] = PM2_HOME
    subprocess.run([get_pm2_cmd(), 'resurrect'], capture_output=True, text=True, env=env)
except Exception:
    pass

load_dotenv()

app = Flask(__name__)
csrf = CSRFProtect(app)

app.secret_key = os.environ.get('FLASK_SECRET_KEY')
if not app.secret_key:
    logging.warning("No FLASK_SECRET_KEY set in environment. Using a random key. Sessions will invalidate on restart.")
    app.secret_key = os.urandom(24)

from flask_sock import Sock
sock = Sock(app)
app.config['MAX_CONTENT_LENGTH'] = 1000 * 1024 * 1024  # 1GB limit

from terminal_mgr import register_terminal_websocket
register_terminal_websocket(sock)

# --- Auto-Updater ---
import threading
import time
from updater_mgr import get_settings, get_version_info, perform_update, restart_service

def auto_updater_worker():
    time.sleep(30)
    while True:
        try:
            settings = get_settings()
            if settings.get("auto_update"):
                info = get_version_info()
                if info.get("update_available"):
                    success, msg = perform_update()
                    if success:
                        restart_service()
        except Exception as e:
            print(f"Updater error: {e}")
        time.sleep(3600)

updater_thread = threading.Thread(target=auto_updater_worker, daemon=True)
updater_thread.start()

# --- Custom Filters & Global Branding Context ---
import datetime as _dt
import branding_mgr as _branding_mgr
from flask import send_file as _flask_send_file

@app.template_filter('datetimeformat')
def _datetimeformat(ts):
    try:
        return _dt.datetime.fromtimestamp(int(ts)).strftime('%Y-%m-%d %H:%M')
    except Exception:
        return ''

@app.context_processor
def _inject_branding():
    try:
        return {'branding': _branding_mgr.get_branding()}
    except Exception:
        return {'branding': dict(_branding_mgr.DEFAULT_BRANDING, accent_hover='#1d4ed8', accent_soft='rgba(37,99,235,0.12)', accent_ring='rgba(37,99,235,0.22)', initials='LC', has_custom_logo=False)}

@app.route('/branding/logo')
def serve_branding_logo():
    path, mime = _branding_mgr.get_custom_logo_file()
    if not path:
        return ('Not found', 404)
    resp = _flask_send_file(path, mimetype=mime, max_age=300)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp

# --- Register Blueprints ---
import sys
# Add current dir to path to ensure imports work correctly from blueprints
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from lib.routes_auth import auth_bp
from lib.routes_dashboard import dashboard_bp
from lib.routes_domains import domains_bp
from lib.routes_databases import databases_bp
from lib.routes_nextjs import nextjs_bp
from lib.routes_filemanager import filemanager_bp
from lib.routes_system import system_bp
from lib.routes_wordpress import wordpress_bp
from lib.routes_admin import admin_bp
from lib.routes_docker import docker_bp
from lib.routes_php import php_bp
from lib.routes_dns import dns_bp
from lib.routes_cicd import cicd_bp, git_webhook_api
from lib.routes_migration import migration_bp

app.register_blueprint(auth_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(domains_bp)
app.register_blueprint(databases_bp)
app.register_blueprint(nextjs_bp)
app.register_blueprint(filemanager_bp)
app.register_blueprint(system_bp)
app.register_blueprint(wordpress_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(docker_bp)
app.register_blueprint(php_bp)
app.register_blueprint(dns_bp)
app.register_blueprint(cicd_bp)
app.register_blueprint(migration_bp)
csrf.exempt(git_webhook_api)

# --- Brute-Force Ban & Admin IP Allowlist Guard ---
from flask import request as _flask_request, session as _flask_session, jsonify as _flask_jsonify
from markupsafe import escape as _html_escape
import login_security_mgr as _login_sec_mgr

@app.before_request
def _enforce_panel_ip_security():
    path = _flask_request.path or ""
    if path.startswith("/static/") or path.startswith("/api/webhook/"):
        return None
    try:
        client_ip = _login_sec_mgr.get_client_ip(_flask_request)
        if _login_sec_mgr.is_ip_banned(client_ip):
            _flask_session.clear()
            msg = f"Access denied: IP {client_ip} is currently banned."
            if _flask_request.path.startswith("/api/") or _flask_request.is_json:
                return _flask_jsonify({"success": False, "message": msg}), 403
            return f"<h3>403 Forbidden</h3><p>{_html_escape(msg)}</p>", 403

        if _flask_session.get("logged_in") and _flask_session.get("role") == "user":
            try:
                from hosting_mgr import is_user_suspended
                s_flag, s_reason = is_user_suspended(_flask_session.get("username"))
                if s_flag:
                    _flask_session.clear()
                    msg = f"Account suspended: {s_reason or 'Contact your administrator.'}"
                    if _flask_request.path.startswith("/api/") or _flask_request.is_json:
                        return _flask_jsonify({"success": False, "message": msg}), 403
                    return f"<h3>403 Account Suspended</h3><p>{_html_escape(msg)}</p>", 403
            except Exception:
                pass

        if _flask_session.get("logged_in") and _flask_session.get("role") == "admin":
            if not _login_sec_mgr.check_admin_ip_allowed(client_ip):
                _flask_session.clear()
                msg = f"Admin access denied: IP {client_ip} is not in the IP allowlist."
                if _flask_request.path.startswith("/api/") or _flask_request.is_json:
                    return _flask_jsonify({"success": False, "message": msg}), 403
                return f"<h3>403 Forbidden</h3><p>{_html_escape(msg)}</p>", 403
        elif path != "/login":
            allowed, msg, _ = _login_sec_mgr.check_access_before_login(client_ip)
            if not allowed:
                if _flask_request.path.startswith("/api/") or _flask_request.is_json:
                    return _flask_jsonify({"success": False, "message": msg}), 403
                return f"<h3>403 Forbidden</h3><p>{_html_escape(msg)}</p>", 403
    except Exception:
        pass
    return None

if __name__ == '__main__':
    # Run on all interfaces, port 2083
    app.run(host='0.0.0.0', port=2083, debug=True)
