import json
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, Response, stream_with_context, jsonify
from auth import login_required
from hosting_mgr import get_users
import isolation_mgr
from security_mgr import validate_input
from php_mgr import (
    SUPPORTED_PHP_VERSIONS,
    DEFAULT_CORE_EXTENSIONS,
    INSTALLABLE_EXTENSIONS,
    INI_DIRECTIVES,
    get_webserver_type,
    get_default_php_version,
    get_installed_php_versions,
    get_php_extensions,
    get_php_domains,
    set_domain_php_version,
    set_default_php_version,
    manage_php_fpm_service,
    install_php_generator,
    uninstall_php_version,
    install_php_extension,
    get_php_ini_settings,
    save_php_ini_settings,
    import_ondrej_key_text,
    get_php_updates_status,
    check_php_updates,
    update_php_generator,
    get_global_slowlog_pools,
    set_global_slowlog,
    read_global_slowlog,
    clear_global_slowlog,
)

php_bp = Blueprint('php', __name__)


def _ndjson_stream_response(is_admin, denied_message, gen_factory):
    """Return a streaming NDJSON Response for admin actions or a 403 payload."""
    if not is_admin:
        return Response(
            json.dumps({
                'progress': 100,
                'message': denied_message,
                'error': True,
            }) + "\n",
            status=403,
            mimetype='application/x-ndjson',
        )
    return Response(
        stream_with_context(gen_factory()),
        mimetype='application/x-ndjson',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
        },
    )


@php_bp.route('/php', methods=['GET', 'POST'])
@login_required
def php_manager():
    role = session.get('role')
    username = session.get('username')
    is_admin = (role == 'admin')

    if request.method == 'POST':
        action = request.form.get('action', '').strip()

        if action == 'install_php':
            version = request.form.get('version', '').strip()
            extensions = request.form.getlist('extensions')
            return _ndjson_stream_response(
                is_admin,
                'Access denied. Only the root user can install PHP versions.',
                lambda: install_php_generator(version, extensions),
            )

        elif action == 'update_php':
            version = request.form.get('version', '').strip()
            return _ndjson_stream_response(
                is_admin,
                'Access denied. Only the root user can update PHP versions.',
                lambda: update_php_generator(version),
            )

        elif action == 'set_domain_php':
            domain = request.form.get('domain', '').strip()
            php_version = request.form.get('php_version', '').strip()
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('php.php_manager'))

            ok, msg = set_domain_php_version(domain, php_version, role, username)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager'))

        elif action == 'bulk_set_domain_php':
            selected_domains = request.form.getlist('domains')
            php_version = request.form.get('php_version', '').strip()
            if not selected_domains:
                flash("Please select at least one domain.", "warning")
                return redirect(url_for('php.php_manager'))

            updated = 0
            errors = []
            for d in selected_domains:
                d = d.strip()
                v, e = validate_input(d, 'domain')
                if not v:
                    errors.append(f"{d}: {e}")
                    continue
                ok, msg = set_domain_php_version(d, php_version, role, username)
                if ok:
                    updated += 1
                else:
                    errors.append(f"{d}: {msg}")

            if updated:
                flash(f"Updated PHP version for {updated} domain(s).", "success")
            if errors:
                flash("Some domains failed: " + " | ".join(errors), "danger")
            return redirect(url_for('php.php_manager'))

        elif action == 'uninstall_php':
            if not is_admin:
                flash("Access denied. Only the root user can uninstall PHP versions.", "danger")
                return redirect(url_for('php.php_manager'))
            version = request.form.get('version', '').strip()
            ok, msg = uninstall_php_version(version)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'set_default_php':
            if not is_admin:
                flash("Access denied. Only the root user can change the system default PHP version.", "danger")
                return redirect(url_for('php.php_manager'))
            version = request.form.get('version', '').strip()
            ok, msg = set_default_php_version(version)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'service_action':
            if not is_admin:
                flash("Access denied. Only the root user can manage PHP-FPM services.", "danger")
                return redirect(url_for('php.php_manager'))
            version = request.form.get('version', '').strip()
            svc_action = request.form.get('svc_action', '').strip()
            ok, msg = manage_php_fpm_service(version, svc_action)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'install_extension':
            if not is_admin:
                flash("Access denied. Only the root user can install PHP extensions.", "danger")
                return redirect(url_for('php.php_manager'))
            version = request.form.get('version', '').strip()
            extension = request.form.get('extension', '').strip()
            ok, msg = install_php_extension(version, extension)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'import_ondrej_key':
            if not is_admin:
                flash("Access denied. Only the root user can configure PHP repositories.", "danger")
                return redirect(url_for('php.php_manager'))
            key_text = request.form.get('pgp_key', '')
            ok, msg = import_ondrej_key_text(key_text)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'check_php_updates':
            if not is_admin:
                flash("Access denied. Only the root user can check for PHP updates.", "danger")
                return redirect(url_for('php.php_manager'))
            ok, msg, _ = check_php_updates()
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='versions'))

        elif action == 'save_ini':
            if not is_admin:
                flash("Access denied. Only the root user can edit global PHP INI settings.", "danger")
                return redirect(url_for('php.php_manager'))
            version = request.form.get('version', '').strip()
            sapi = request.form.get('sapi', 'fpm').strip()
            submitted = {d['key']: request.form.get(d['key'], '') for d in INI_DIRECTIVES}
            ok, msg = save_php_ini_settings(version, sapi, submitted)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='ini', ini_ver=version, ini_sapi=sapi))

        elif action == 'save_user_slowlog':
            target_user = request.form.get('target_user', '').strip() if is_admin else username
            enabled = request.form.get('slowlog_enabled') == '1'
            timeout_sec = request.form.get('timeout_seconds', '2').strip()
            ok, msg = isolation_mgr.set_user_php_slowlog(target_user, enabled, timeout_sec)
            flash(msg, 'success' if ok else 'danger')
            if is_admin:
                return redirect(url_for('php.php_manager', tab='slowlog', slow_user=target_user))
            return redirect(url_for('php.php_manager', tab='slowlog'))

        elif action == 'clear_user_slowlog':
            target_user = request.form.get('target_user', '').strip() if is_admin else username
            version = request.form.get('version', '').strip()
            ok, msg = isolation_mgr.clear_user_slowlog(target_user, version)
            flash(msg, 'success' if ok else 'danger')
            if is_admin:
                return redirect(url_for('php.php_manager', tab='slowlog', slow_user=target_user))
            return redirect(url_for('php.php_manager', tab='slowlog'))

        elif action == 'save_global_slowlog':
            if not is_admin:
                flash("Access denied. Only the root user can manage global PHP-FPM slow logs.", "danger")
                return redirect(url_for('php.php_manager', tab='slowlog'))
            version = request.form.get('version', '').strip()
            enabled = request.form.get('slowlog_enabled') == '1'
            timeout_sec = request.form.get('timeout_seconds', '2').strip()
            ok, msg = set_global_slowlog(version, enabled, timeout_sec)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='slowlog'))

        elif action == 'clear_global_slowlog':
            if not is_admin:
                flash("Access denied. Only the root user can clear global PHP-FPM slow logs.", "danger")
                return redirect(url_for('php.php_manager', tab='slowlog'))
            version = request.form.get('version', '').strip()
            ok, msg = clear_global_slowlog(version)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('php.php_manager', tab='slowlog'))

        return redirect(url_for('php.php_manager'))

    installed_versions = get_installed_php_versions()
    fpm_versions = [v for v in installed_versions if v['has_fpm']]
    installed_fpm_set = {v['version'] for v in fpm_versions}
    installable_versions = [v for v in SUPPORTED_PHP_VERSIONS if v not in installed_fpm_set]
    default_php = get_default_php_version()
    domains = get_php_domains(role, username)
    webserver_type = get_webserver_type()
    php_updates = get_php_updates_status(installed_versions) if is_admin else {}
    total_updates_available = sum(1 for u in php_updates.values() if u.get('has_update'))

    active_tab = request.args.get('tab', 'domains')
    allowed_tabs = ('domains', 'slowlog', 'versions', 'ini') if is_admin else ('domains', 'slowlog')
    if active_tab not in allowed_tabs:
        active_tab = 'domains'

    # Build slowlog state for current user or all users (admin)
    slowlog_users = []
    selected_slow_user = ''
    selected_slow_cfg = {'enabled': False, 'timeout_seconds': 2}
    selected_slow_files = []
    current_user_isolated = False
    global_slowlog_pools = []

    if is_admin:
        all_users = get_users()
        for uname in sorted(all_users.keys()):
            is_iso = isolation_mgr.is_user_isolated(uname)
            ucfg = isolation_mgr.get_user_php_slowlog_settings(uname)
            ufiles = isolation_mgr.list_user_slowlog_files(uname) if is_iso else []
            slowlog_users.append({
                'username': uname,
                'isolated': is_iso,
                'enabled': ucfg['enabled'],
                'timeout_seconds': ucfg['timeout_seconds'],
                'files': ufiles,
                'total_size_kb': round(sum(f['size_kb'] for f in ufiles), 1),
            })
        req_slow_user = request.args.get('slow_user', '').strip()
        iso_usernames = [u['username'] for u in slowlog_users if u['isolated']]
        if req_slow_user in all_users:
            selected_slow_user = req_slow_user
        elif iso_usernames:
            selected_slow_user = iso_usernames[0]
        elif slowlog_users:
            selected_slow_user = slowlog_users[0]['username']

        if selected_slow_user:
            current_user_isolated = isolation_mgr.is_user_isolated(selected_slow_user)
            selected_slow_cfg = isolation_mgr.get_user_php_slowlog_settings(selected_slow_user)
            selected_slow_files = isolation_mgr.list_user_slowlog_files(selected_slow_user) if current_user_isolated else []
        global_slowlog_pools = get_global_slowlog_pools()
    else:
        selected_slow_user = username or ''
        current_user_isolated = isolation_mgr.is_user_isolated(selected_slow_user)
        selected_slow_cfg = isolation_mgr.get_user_php_slowlog_settings(selected_slow_user)
        selected_slow_files = isolation_mgr.list_user_slowlog_files(selected_slow_user) if current_user_isolated else []

    selected_ini_ver = ''
    selected_ini_sapi = 'fpm'
    ini_path = None
    ini_values = {}

    if is_admin and installed_versions:
        ver_map = {v['version']: v for v in installed_versions}
        req_ver = request.args.get('ini_ver', '').strip()
        if req_ver in ver_map:
            selected_ini_ver = req_ver
        elif default_php in ver_map:
            selected_ini_ver = default_php
        else:
            selected_ini_ver = installed_versions[0]['version']

        available_sapis = list(ver_map[selected_ini_ver]['ini_files'].keys())
        req_sapi = request.args.get('ini_sapi', '').strip()
        if req_sapi in available_sapis:
            selected_ini_sapi = req_sapi
        elif 'fpm' in available_sapis:
            selected_ini_sapi = 'fpm'
        elif available_sapis:
            selected_ini_sapi = available_sapis[0]

        ini_path, ini_values = get_php_ini_settings(selected_ini_ver, selected_ini_sapi)

    return render_template(
        'php.html',
        is_admin=is_admin,
        webserver_type=webserver_type,
        default_php=default_php,
        installed_versions=installed_versions,
        fpm_versions=fpm_versions,
        installable_versions=installable_versions,
        supported_versions=SUPPORTED_PHP_VERSIONS,
        core_extensions=DEFAULT_CORE_EXTENSIONS,
        installable_extensions=INSTALLABLE_EXTENSIONS,
        domains=domains,
        active_tab=active_tab,
        ini_directives=INI_DIRECTIVES,
        selected_ini_ver=selected_ini_ver,
        selected_ini_sapi=selected_ini_sapi,
        ini_path=ini_path,
        ini_values=ini_values,
        php_updates=php_updates,
        total_updates_available=total_updates_available,
        slowlog_users=slowlog_users,
        selected_slow_user=selected_slow_user,
        selected_slow_cfg=selected_slow_cfg,
        selected_slow_files=selected_slow_files,
        current_user_isolated=current_user_isolated,
        global_slowlog_pools=global_slowlog_pools,
    )


@php_bp.route('/api/php/extensions/<version>')
@login_required
def api_php_extensions(version):
    if session.get('role') != 'admin':
        return jsonify({'error': 'Access denied.'}), 403
    modules = get_php_extensions(version)
    return jsonify({'version': version, 'modules': modules})


@php_bp.route('/api/php/slowlog')
@login_required
def api_php_slowlog():
    role = session.get('role')
    username = session.get('username')
    is_admin = (role == 'admin')

    scope = request.args.get('scope', 'user').strip()
    version = request.args.get('version', '').strip()

    if scope == 'global':
        if not is_admin:
            return jsonify({'success': False, 'message': 'Access denied.'}), 403
        ok, content, path = read_global_slowlog(version)
        return jsonify({'success': ok, 'content': content, 'path': path}), (200 if ok else 400)

    target_user = request.args.get('target_user', '').strip() if is_admin else username
    if not target_user:
        return jsonify({'success': False, 'message': 'Target user is required.'}), 400
    ok, content, path = isolation_mgr.read_user_slowlog(target_user, version)
    return jsonify({'success': ok, 'content': content, 'path': path}), (200 if ok else 400)
