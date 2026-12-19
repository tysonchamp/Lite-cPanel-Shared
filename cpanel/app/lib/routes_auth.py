from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from auth import check_system_password, change_system_password, login_required
from hosting_mgr import get_users
from ftp_mgr import change_ftp_password, pure_ftp_user_exists, check_pureftpd_installed
import login_security_mgr
import logging

auth_bp = Blueprint('auth', __name__)

auth_logger = logging.getLogger('cpanel_auth')


def log_auth_failure(username, ip):
    auth_logger.info(f"Failed login attempt for user {username} from {ip}")


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('dashboard.dashboard'))

    client_ip = login_security_mgr.get_client_ip(request)
    user_agent = request.headers.get('User-Agent', '')

    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''

        allowed, block_msg, block_ev = login_security_mgr.check_access_before_login(client_ip)
        if not allowed:
            login_security_mgr.record_login_event(
                block_ev or 'login_blocked_ban',
                username,
                client_ip,
                user_agent=user_agent,
                detail=block_msg,
            )
            flash(block_msg, 'danger')
            return render_template('login.html'), 403

        if check_system_password(username, password):
            # Determine role before checking admin-only IP allowlist or account suspension
            users_db = get_users()
            role = 'user' if username in users_db else 'admin'

            if role == 'user' and users_db.get(username, {}).get('suspended'):
                s_reason = users_db[username].get('suspend_reason') or 'Contact your hosting administrator.'
                msg = f"Account suspended: {s_reason}"
                login_security_mgr.record_login_event(
                    'login_blocked_allowlist',
                    username,
                    client_ip,
                    user_agent=user_agent,
                    role=role,
                    detail=msg,
                )
                flash(msg, 'danger')
                return render_template('login.html'), 403

            if role == 'admin' and not login_security_mgr.check_admin_ip_allowed(client_ip):
                msg = f"Admin login denied: IP {client_ip} is not in the Admin IP allowlist."
                login_security_mgr.record_login_event(
                    'login_blocked_allowlist',
                    username,
                    client_ip,
                    user_agent=user_agent,
                    role=role,
                    detail=msg,
                )
                flash(msg, 'danger')
                return render_template('login.html'), 403

            login_security_mgr.handle_successful_login(username, client_ip, role, user_agent=user_agent)

            session['logged_in'] = True
            session['username'] = username
            session['role'] = role

            flash('Logged in successfully!', 'success')

            # Prevent open redirects
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/'):
                next_page = url_for('dashboard.dashboard')
            return redirect(next_page)
        else:
            log_auth_failure(username, client_ip)
            auto_banned, ban_msg = login_security_mgr.handle_failed_login(username, client_ip, user_agent=user_agent)
            if auto_banned and ban_msg:
                flash('Too many failed login attempts. Your IP has been temporarily banned.', 'danger')
            else:
                flash('Invalid username or password', 'danger')
    return render_template('login.html')


@auth_bp.route('/logout')
def logout():
    if session.get('logged_in'):
        try:
            login_security_mgr.record_login_event(
                'logout',
                session.get('username') or '',
                login_security_mgr.get_client_ip(request),
                user_agent=request.headers.get('User-Agent', ''),
                role=session.get('role') or '',
                detail='Logged out',
            )
        except Exception:
            pass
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
