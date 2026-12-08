from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from auth import check_system_password, change_system_password, login_required
from hosting_mgr import get_users
from ftp_mgr import change_ftp_password, pure_ftp_user_exists, check_pureftpd_installed
import subprocess
import logging

auth_bp = Blueprint('auth', __name__)

auth_logger = logging.getLogger('cpanel_auth')

def log_auth_failure(username, ip):
    auth_logger.info(f"Failed login attempt for user {username} from {ip}")

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('dashboard.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        if check_system_password(username, password):
            # Auto-Whitelist IP in CSF (Temporary Allow for 1 Hour)
            try:
                # Robust IP detection
                user_ip = request.headers.get('CF-Connecting-IP') or \
                          request.headers.get('X-Real-IP') or \
                          request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()
                
                # Run CSF and log result for debugging
                res = subprocess.run(['/usr/sbin/csf', '-ta', user_ip, '3600', f'cPanel Login: {username}'], capture_output=True, text=True)
                with open('/tmp/csf_debug.log', 'a') as f:
                    f.write(f"Login OK: User={username} | IP={user_ip} | Exit={res.returncode} | Out={res.stdout} | Err={res.stderr}\n")
            except Exception as e:
                with open('/tmp/csf_debug.log', 'a') as f:
                    f.write(f"Login Error: {str(e)}\n")

            session['logged_in'] = True
            session['username'] = username
            
            # Determine role
            users_db = get_users()
            if username in users_db:
                session['role'] = 'user'
            else:
                session['role'] = 'admin'
                
            flash('Logged in successfully!', 'success')

            # Prevent open redirects
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/'):
                next_page = url_for('dashboard.dashboard')
            return redirect(next_page)
        else:
            # Capture real IP even if behind proxy
            user_ip = request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()
            log_auth_failure(username, user_ip)
            flash('Invalid username or password', 'danger')
    return render_template('login.html')

@auth_bp.route('/logout')
def logout():
    session.pop('logged_in', None)
    session.pop('username', None)
    session.pop('role', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))


def _handle_self_password_update():
    """Validate and apply a password change for the currently logged-in account."""
    username = session.get('username') or ''
    role = session.get('role')
    current_password = request.form.get('current_password') or ''
    new_password = request.form.get('new_password') or ''
    confirm_password = request.form.get('confirm_password') or ''
    sync_ftp = request.form.get('sync_ftp') == '1'

    if not current_password or not new_password or not confirm_password:
        flash('All password fields are required.', 'danger')
        return False

    if new_password != confirm_password:
        flash('New password and confirmation do not match.', 'danger')
        return False

    ok, msg = change_system_password(
        username,
        new_password,
        current_password=current_password,
        verify_current=True,
    )
    flash(msg, 'success' if ok else 'danger')

    if ok and role == 'user' and sync_ftp and pure_ftp_user_exists(username):
        ftp_ok, ftp_msg = change_ftp_password(username, new_password)
        if ftp_ok:
            flash('Your matching FTP/SFTP password was also updated.', 'success')
        else:
            flash(f'Panel password updated, but FTP sync failed: {ftp_msg}', 'warning')

    return ok


@auth_bp.route('/account/password', methods=['GET', 'POST'])
@login_required
def account_password():
    if request.method == 'POST':
        _handle_self_password_update()
        return redirect(url_for('auth.account_password'))
    return render_template(
        'account_password.html',
        ftp_installed=check_pureftpd_installed(),
    )


@auth_bp.route('/account/change-password', methods=['POST'])
@login_required
def change_own_password():
    next_url = request.form.get('next') or ''
    if not next_url.startswith('/') or next_url.startswith('//'):
        next_url = url_for('dashboard.dashboard')

    _handle_self_password_update()
    return redirect(next_url)
