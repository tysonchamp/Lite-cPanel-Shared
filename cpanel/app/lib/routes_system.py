import json
import os
import uuid
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, Response, stream_with_context, jsonify, send_file
from auth import login_required, admin_required, change_system_password
import socket

from cron_mgr import get_cron_jobs, add_cron_job, delete_cron_job, enable_ssl_renewal
from os_updates_mgr import (get_os_info, load_cached_updates, list_upgradable_packages,
                            get_os_updates_summary, apt_update_stream_generator,
                            apt_upgrade_stream_generator, trigger_server_reboot,
                            AUTOUPDATE_SCHEDULE_PRESETS, get_autoupdate_settings,
                            save_autoupdate_settings, send_update_notification)
import logs_mgr
from backup_mgr import (get_backup_settings, save_backup_settings, trigger_manual_backup,
                        get_local_backups, delete_local_backup,
                        get_backup_schedule_presets, ALLOWED_BACKUP_CRONS,
                        get_local_backup_filepath, start_restore_job, get_restore_job_status,
                        list_s3_backups, list_ftp_backups, get_backup_log)
from csf_mgr import (check_csf_installed, get_csf_status, csf_action, csf_ip_action, csf_temp_ip_action,
                           get_csf_file, save_csf_file, get_csf_temp_entries,
                           get_open_ports, get_csf_conf_settings, save_csf_conf_key, remove_from_csf_file)
from modsec_mgr import (check_modsec_installed, get_modsec_status, set_modsec_status,
                        get_modsec_profiles, get_domains_modsec_status, toggle_domain_modsec,
                        get_modsec_config, save_modsec_config, get_modsec_audit_log,
                        activate_modsec_profile, test_modsec_config, webserver_action, install_modsecurity_generator)
from settings_mgr import (get_system_logs, get_editable_configs, read_config_file, save_config_file,
                          set_server_hostname, generate_hostname_ssl, enable_panel_ssl)
from updater_mgr import get_settings, get_version_info, perform_update, restart_service, save_settings

system_bp = Blueprint('system', __name__)

@system_bp.route('/terminal')
@login_required
@admin_required
def terminal():
    return render_template('terminal.html')

@system_bp.route('/cron', methods=['GET', 'POST'])
@login_required
def cron():
    target_user = None if session.get('role') == 'admin' else session.get('username')

    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'add':
            schedule = request.form.get('schedule', '')
            command = request.form.get('command', '')
            success, msg = add_cron_job(schedule, command, target_user)
            flash(msg, "success" if success else "danger")
            
        elif action == 'delete':
            index = request.form.get('index')
            success, msg = delete_cron_job(index, target_user)
            flash(msg, "success" if success else "danger")
            
        elif action == 'setup_ssl':
            if session.get('role') != 'admin':
                flash("Access denied.", "danger")
            else:
                success, msg = enable_ssl_renewal()
                flash(msg, "success" if success else "warning")
            
        return redirect(url_for('system.cron'))

    cron_jobs = get_cron_jobs(target_user)
    is_isolated_cron = False
    if target_user:
        try:
            import isolation_mgr
            is_isolated_cron = isolation_mgr.is_user_isolated(target_user)
        except Exception:
            pass
    return render_template('cron.html', cron_jobs=cron_jobs, is_isolated_cron=is_isolated_cron)

@system_bp.route('/backups', methods=['GET', 'POST'])
@login_required
@admin_required
def backups():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'save_settings':
            raw_s3_ret = (request.form.get('s3_retention_days') or '').strip()
            s3_retention_days = ''
            if raw_s3_ret:
                try:
                    s3_retention_days = max(0, int(raw_s3_ret))
                except ValueError:
                    s3_retention_days = ''

            try:
                retention_days = max(1, int(request.form.get('retention_days') or 7))
            except ValueError:
                retention_days = 7

            try:
                user_backup_keep_latest = max(1, min(10, int(request.form.get('user_backup_keep_latest') or 1)))
            except ValueError:
                user_backup_keep_latest = 1

            settings = {
                'backup_mysql': request.form.get('backup_mysql') == 'yes',
                'backup_files': request.form.get('backup_files') == 'yes',
                'local_enabled': request.form.get('local_enabled') == 'yes',
                'ftp_enabled': request.form.get('ftp_enabled') == 'yes',
                'ftp_protocol': (request.form.get('ftp_protocol') or 'ftp').strip().lower(),
                'ftp_host': request.form.get('ftp_host', '').strip(),
                'ftp_port': request.form.get('ftp_port', '21').strip(),
                'ftp_user': request.form.get('ftp_user', '').strip(),
                'ftp_pass': request.form.get('ftp_pass', ''),
                'ftp_path': request.form.get('ftp_path', '/').strip(),
                's3_enabled': request.form.get('s3_enabled') == 'yes',
                's3_endpoint': request.form.get('s3_endpoint', '').strip(),
                's3_access_key': request.form.get('s3_access_key', '').strip(),
                's3_secret_key': request.form.get('s3_secret_key', ''),
                's3_bucket': request.form.get('s3_bucket', '').strip(),
                's3_region': request.form.get('s3_region', '').strip(),
                's3_path': request.form.get('s3_path', '').strip().strip('/'),
                's3_retention_days': s3_retention_days,
                'retention_days': retention_days,
                'user_backup_keep_latest': user_backup_keep_latest,
                'schedule': request.form.get('schedule', '').strip()
            }
            success, msg = save_backup_settings(settings)
            flash(msg, "success" if success else "danger")
            return redirect(url_for('system.backups', tab='settings'))
            
        elif action == 'trigger_backup':
            success, msg = trigger_manual_backup()
            flash(msg, "success" if success else "danger")
            return redirect(url_for('system.backups', tab='local'))
            
        elif action == 'delete_backup':
            filename = request.form.get('filename')
            success, msg = delete_local_backup(filename)
            flash(msg, "success" if success else "danger")
            return redirect(url_for('system.backups', tab='local'))
            
        return redirect(url_for('system.backups'))

    settings = get_backup_settings()
    local_backups = get_local_backups()
    schedule_presets = get_backup_schedule_presets()
    is_legacy_schedule = bool(settings.get('schedule')) and settings.get('schedule') not in ALLOWED_BACKUP_CRONS
    active_tab = (request.args.get('tab') or 'settings').strip()
    if active_tab not in ('settings', 'local', 'ftp', 's3'):
        active_tab = 'settings'
    return render_template(
        'backups.html',
        settings=settings,
        local_backups=local_backups,
        schedule_presets=schedule_presets,
        is_legacy_schedule=is_legacy_schedule,
        active_tab=active_tab,
    )


@system_bp.route('/backups/restore', methods=['POST'])
@login_required
@admin_required
def backups_restore():
    """Starts a background restore job from a local backup, S3 object, or uploaded file."""
    wants_json = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or 'application/json' in (request.headers.get('Accept') or '')
    )

    source_type = (request.form.get('source_type') or 'local').strip()
    backup_type = (request.form.get('backup_type') or '').strip()
    target_name = (request.form.get('target_name') or '').strip()
    clean_replace = request.form.get('clean_replace') in ('yes', '1', 'true', 'on')
    create_missing = request.form.get('create_missing', 'yes') in ('yes', '1', 'true', 'on')
    create_safety_backup = request.form.get('create_safety_backup') in ('yes', '1', 'true', 'on')

    staged_upload = None
    cleanup_source = False
    if source_type == 'upload':
        upload_file = request.files.get('backup_file')
        if not upload_file or not upload_file.filename:
            msg = "Please select a backup file (.sql, .sql.gz, or .tar.gz) to upload."
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('system.backups'))

        lower_name = upload_file.filename.lower()
        if lower_name.endswith('.tar.gz'):
            ext = '.tar.gz'
        elif lower_name.endswith('.sql.gz'):
            ext = '.sql.gz'
        elif lower_name.endswith('.sql'):
            ext = '.sql'
        else:
            msg = "Unsupported backup file extension. Allowed: .sql, .sql.gz, .tar.gz"
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('system.backups'))

        os.makedirs('/tmp/lite_cpanel_restore', exist_ok=True)
        staged_upload = os.path.join('/tmp/lite_cpanel_restore', f"upload_{uuid.uuid4().hex}{ext}")
        upload_file.save(staged_upload)
        source_identifier = staged_upload
        cleanup_source = True
    else:
        source_identifier = (request.form.get('source_identifier') or '').strip()

    ok, job_id, msg = start_restore_job(
        source_type=source_type,
        backup_type=backup_type,
        target_name=target_name,
        source_identifier=source_identifier,
        clean_replace=clean_replace,
        create_missing=create_missing,
        create_safety_backup=create_safety_backup,
        cleanup_source=cleanup_source,
    )
    if not ok and staged_upload and os.path.exists(staged_upload):
        try:
            os.remove(staged_upload)
        except OSError:
            pass

    if wants_json:
        return jsonify({'success': ok, 'job_id': job_id, 'message': msg}), (200 if ok else 400)

    flash(msg, 'info' if ok else 'danger')
    return redirect(url_for('system.backups'))


@system_bp.route('/backups/restore-status/<job_id>')
@login_required
@admin_required
def backups_restore_status(job_id):
    """Returns JSON status of a running or finished backup restore job."""
    job = get_restore_job_status(job_id)
    if not job:
        return jsonify({'status': 'not_found', 'message': 'Restore job not found.'}), 404
    return jsonify(job)


@system_bp.route('/backups/download')
@login_required
@admin_required
def backups_download():
    """Downloads a local backup archive or SQL dump safely."""
    filename = request.args.get('filename', '')
    filepath = get_local_backup_filepath(filename)
    if not filepath:
        flash("Backup file not found or invalid path.", "danger")
        return redirect(url_for('system.backups'))
    return send_file(filepath, as_attachment=True, download_name=os.path.basename(filepath))


@system_bp.route('/backups/s3-list')
@login_required
@admin_required
def backups_s3_list():
    """Lists restorable backups from the configured S3 / DigitalOcean Spaces bucket."""
    ok, msg, items = list_s3_backups()
    return jsonify({'success': ok, 'message': msg, 'items': items}), (200 if ok else 400)


@system_bp.route('/backups/ftp-list')
@login_required
@admin_required
def backups_ftp_list():
    """Lists restorable backups from the configured Remote FTP / FTPS / SFTP server."""
    ok, msg, items = list_ftp_backups()
    return jsonify({'success': ok, 'message': msg, 'items': items}), (200 if ok else 400)


@system_bp.route('/backups/log')
@login_required
@admin_required
def backups_log():
    """Returns the recent tail of /var/log/lite-cpanel-backup.log."""
    return jsonify({'log': get_backup_log()})


def _resolve_self_backup_user():
    """Always bind shared accounts strictly to their own username; allow admins to inspect a chosen user."""
    if session.get('role') == 'admin':
        requested = (request.form.get('account_user') or request.args.get('user') or '').strip()
        if requested:
            return requested
        return None
    return (session.get('username') or '').strip()


@system_bp.route('/my-backups', methods=['GET', 'POST'])
@login_required
def my_backups():
    import hosting_mgr
    import user_backup_mgr

    is_admin = session.get('role') == 'admin'
    all_users = sorted(hosting_mgr.get_users().keys()) if is_admin else []
    target_user = _resolve_self_backup_user()
    if is_admin and not target_user:
        if all_users:
            target_user = all_users[0]
        else:
            flash("No shared hosting accounts exist yet.", "info")
            return redirect(url_for('system.backups'))

    if not target_user or (is_admin and target_user not in all_users):
        flash("Hosting account not found.", "danger")
        return redirect(url_for('system.backups') if is_admin else url_for('dashboard.dashboard'))

    if request.method == 'POST':
        wants_json = (
            request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            or 'application/json' in (request.headers.get('Accept') or '')
        )
        action = request.form.get('action')
        back_url = url_for('system.my_backups', user=target_user) if is_admin else url_for('system.my_backups')

        if action == 'save_settings':
            if not is_admin:
                flash("Backup schedule and retention settings are managed by the server administrator.", "danger")
                return redirect(back_url)
            ok, msg = user_backup_mgr.save_user_backup_settings(
                target_user,
                backup_files=request.form.get('backup_files') == 'yes',
                backup_mysql=request.form.get('backup_mysql') == 'yes',
                schedule=request.form.get('schedule', ''),
                retention_count=request.form.get('retention_count', 5),
            )
            flash(msg, 'success' if ok else 'danger')
            return redirect(back_url + ('&' if '?' in back_url else '?') + 'tab=schedule')

        elif action == 'trigger_backup':
            scope_mode = (request.form.get('scope_mode') or 'configured').strip()
            if scope_mode == 'custom':
                bf = request.form.get('backup_files') == 'yes'
                bm = request.form.get('backup_mysql') == 'yes'
                selected_dbs = request.form.getlist('selected_dbs') if bm else []
                if bm and not selected_dbs:
                    bm = False
            else:
                admin_policy = user_backup_mgr.get_admin_user_backup_policy()
                bf = admin_policy['backup_files']
                bm = admin_policy['backup_mysql']
                selected_dbs = None

            ok, job_id, msg = user_backup_mgr.start_user_backup_job(
                target_user,
                backup_files=bf,
                backup_mysql=bm,
                selected_dbs=selected_dbs,
            )
            if wants_json:
                return jsonify({'success': ok, 'job_id': job_id, 'message': msg}), (200 if ok else 400)
            flash(msg, 'info' if ok else 'danger')
            return redirect(back_url)

        elif action == 'delete_backup':
            fname = request.form.get('filename', '')
            ok, msg = user_backup_mgr.delete_user_backup(target_user, fname)
            flash(msg, 'success' if ok else 'danger')
            return redirect(back_url)

        return redirect(back_url)

    settings = user_backup_mgr.get_user_backup_settings(target_user)
    admin_policy = user_backup_mgr.get_admin_user_backup_policy()
    backups, self_bytes, self_human = user_backup_mgr.list_user_backups(target_user)
    owned_dbs = user_backup_mgr._get_owned_databases(target_user)
    has_public_html = os.path.isdir(os.path.join('/home', target_user, 'public_html'))
    active_tab = (request.args.get('tab') or 'backups').strip()
    allowed_tabs = ('backups', 'create', 'schedule') if is_admin else ('backups', 'create')
    if active_tab not in allowed_tabs:
        active_tab = 'backups'

    return render_template(
        'user_backups.html',
        target_user=target_user,
        is_admin=is_admin,
        all_users=all_users,
        settings=settings,
        admin_policy=admin_policy,
        backups=backups,
        storage_bytes=self_bytes,
        storage_human=self_human,
        owned_dbs=owned_dbs,
        has_public_html=has_public_html,
        schedule_presets=user_backup_mgr.get_schedule_presets(),
        active_tab=active_tab,
    )


@system_bp.route('/my-backups/download')
@login_required
def my_backups_download():
    import user_backup_mgr

    target_user = _resolve_self_backup_user()
    if not target_user:
        flash("Account not specified.", "danger")
        return redirect(url_for('system.backups'))
    source_type = (request.args.get('source_type') or 'self').strip()
    filename = request.args.get('filename', '')
    fpath = user_backup_mgr.get_downloadable_backup_path(target_user, source_type, filename)
    if not fpath:
        flash("Backup file not found or access denied.", "danger")
        return redirect(url_for('system.my_backups', user=target_user) if session.get('role') == 'admin' else url_for('system.my_backups'))
    return send_file(fpath, as_attachment=True, download_name=os.path.basename(fpath))


@system_bp.route('/my-backups/restore', methods=['POST'])
@login_required
def my_backups_restore():
    import user_backup_mgr

    wants_json = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or 'application/json' in (request.headers.get('Accept') or '')
    )
    target_user = _resolve_self_backup_user()
    if not target_user:
        msg = "Hosting account not specified."
        if wants_json:
            return jsonify({'success': False, 'message': msg}), 400
        flash(msg, 'danger')
        return redirect(url_for('system.backups'))

    source_type = (request.form.get('source_type') or 'self').strip()
    backup_type = (request.form.get('backup_type') or 'files').strip()
    target_db = (request.form.get('target_db') or '').strip()
    clean_replace = request.form.get('clean_replace') in ('yes', '1', 'true', 'on')
    create_safety_backup = request.form.get('create_safety_backup', 'yes') in ('yes', '1', 'true', 'on')

    staged_upload = None
    cleanup_source = False
    if source_type == 'upload':
        upload_file = request.files.get('backup_file')
        if not upload_file or not upload_file.filename:
            msg = "Please select a backup file (.tar.gz, .sql, or .sql.gz) to upload."
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('system.my_backups'))

        low = upload_file.filename.lower()
        if low.endswith('.tar.gz'):
            ext = '.tar.gz'
            backup_type = 'files'
        elif low.endswith('.sql.gz'):
            ext = '.sql.gz'
            backup_type = 'mysql'
        elif low.endswith('.sql'):
            ext = '.sql'
            backup_type = 'mysql'
        else:
            msg = "Unsupported file format. Allowed: .tar.gz, .sql, .sql.gz"
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('system.my_backups'))

        os.makedirs('/tmp/lite_cpanel_user_restore', mode=0o700, exist_ok=True)
        staged_upload = os.path.join('/tmp/lite_cpanel_user_restore', f"u_{uuid.uuid4().hex}{ext}")
        upload_file.save(staged_upload)
        source_identifier = staged_upload
        cleanup_source = True
    else:
        source_identifier = (request.form.get('source_identifier') or '').strip()

    ok, job_id, msg = user_backup_mgr.start_user_restore_job(
        username=target_user,
        source_type=source_type,
        backup_type=backup_type,
        source_identifier=source_identifier,
        target_db=target_db,
        clean_replace=clean_replace,
        create_safety_backup=create_safety_backup,
        cleanup_source=cleanup_source,
    )
    if not ok and staged_upload and os.path.exists(staged_upload):
        try:
            os.remove(staged_upload)
        except OSError:
            pass

    if wants_json:
        return jsonify({'success': ok, 'job_id': job_id, 'message': msg}), (200 if ok else 400)
    flash(msg, 'info' if ok else 'danger')
    return redirect(url_for('system.my_backups', user=target_user) if session.get('role') == 'admin' else url_for('system.my_backups'))


@system_bp.route('/my-backups/job-status/<job_id>')
@login_required
def my_backups_job_status(job_id):
    import user_backup_mgr

    target_user = _resolve_self_backup_user()
    if not target_user:
        return jsonify({'status': 'not_found', 'message': 'Account not found.'}), 404
    job = user_backup_mgr.get_job_status(job_id, target_user)
    if not job:
        return jsonify({'status': 'not_found', 'message': 'Job not found.'}), 404
    return jsonify(job)

@system_bp.route('/firewall', methods=['GET', 'POST'])
@login_required
def firewall():
    csf_installed = check_csf_installed()

    if request.method == 'POST':
        action = request.form.get('action')

        if action in ['start', 'stop', 'restart']:
            success, message = csf_action(action)
            flash(message, 'success' if success else 'danger')

        elif action in ['allow_ip', 'deny_ip', 'unallow_ip', 'undeny_ip']:
            ip = request.form.get('ip')
            comment = request.form.get('comment', '')
            action_type = action.split('_')[0]
            success, message = csf_ip_action(action_type, ip, comment)
            flash(message, 'success' if success else 'danger')

        elif action == 'temp_ip':
            ip = request.form.get('ip')
            type_ = request.form.get('type')
            ttl = request.form.get('ttl')
            ports = request.form.get('ports', '')
            direction = request.form.get('direction', '')
            comment = request.form.get('comment', '')
            
            success, message = csf_temp_ip_action(type_, ip, ttl, ports, direction, comment)
            flash(message, 'success' if success else 'danger')

        elif action == 'save_csf_file':
            file_type = request.form.get('file_type')
            content = request.form.get('content')
            success, message = save_csf_file(file_type, content)
            flash(message, 'success' if success else 'danger')

        elif action == 'save_csf_conf_key':
            key   = request.form.get('conf_key')
            value = request.form.get('conf_value')
            success, message = save_csf_conf_key(key, value)
            flash(message, 'success' if success else 'danger')

        elif action == 'remove_rule':
            file_type = request.form.get('file_type')
            rule_raw = request.form.get('rule_raw')
            success, message = remove_from_csf_file(file_type, rule_raw)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('system.firewall'))

    from csf_mgr import get_parsed_csf_file
    context = {
        'csf_installed':    csf_installed,
        'csf_status':       get_csf_status() if csf_installed else None,
        'csf_allow_file':   get_csf_file('allow')  if csf_installed else "",
        'csf_deny_file':    get_csf_file('deny')   if csf_installed else "",
        'csf_ignore_file':  get_csf_file('ignore') if csf_installed else "",
        'csf_pignore_file': get_csf_file('pignore') if csf_installed else "",
        'csf_regex_file':   get_csf_file('regex') if csf_installed else "",
        'csf_config_file':  get_csf_file('config') if csf_installed else "",
        'parsed_allow':     get_parsed_csf_file('allow') if csf_installed else [],
        'parsed_deny':      get_parsed_csf_file('deny') if csf_installed else [],
        'csf_temp':         get_csf_temp_entries() if csf_installed else [],
        'csf_ports':        get_open_ports()        if csf_installed else {},
        'csf_conf_settings': get_csf_conf_settings() if csf_installed else [],
    }
    return render_template('firewall.html', **context)

@system_bp.route('/modsecurity', methods=['GET', 'POST'])
@login_required
@admin_required
def modsecurity():
    modsec_installed = check_modsec_installed()

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'install_modsec':
            return Response(stream_with_context(install_modsecurity_generator()), mimetype='application/x-ndjson')

        if action == 'set_modsec_status':
            status = request.form.get('status')
            success, message = set_modsec_status(status)
            flash(message, 'success' if success else 'danger')
        
        elif action == 'toggle_domain':
            domain = request.form.get('domain')
            enabled = request.form.get('enabled') == 'true'
            success, message = toggle_domain_modsec(domain, enabled)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'save_config':
            file_type = request.form.get('file_type')
            content = request.form.get('content')
            success, message = save_modsec_config(file_type, content)
            flash(message, 'success' if success else 'danger')
        
        elif action == 'activate_profile':
            profile_id = request.form.get('profile_id')
            success, message = activate_modsec_profile(profile_id)
            flash(message, 'success' if success else 'danger')

        elif action == 'test_config':
            success, message = test_modsec_config()
            flash(message, 'success' if success else 'danger')

        elif action in ['reload', 'restart']:
            success, message = webserver_action(action)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('system.modsecurity'))

    domain_filter = request.args.get('domain')

    context = {
        'modsec_installed': modsec_installed,
        'modsec_status':    get_modsec_status()     if modsec_installed else None,
        'modsec_log':       get_modsec_audit_log(domain_filter) if modsec_installed else "",
        'modsec_profiles':  get_modsec_profiles()   if modsec_installed else [],
        'domain_modsec':    get_domains_modsec_status() if modsec_installed else [],
        'main_config':      get_modsec_config('main')   if modsec_installed else "",
        'custom_rules':     get_modsec_config('custom') if modsec_installed else "",
        'disabled_rules':   get_modsec_config('disabled') if modsec_installed else "",
        'current_filter':   domain_filter
    }
    return render_template('modsecurity.html', **context)

@system_bp.route('/settings', methods=['GET', 'POST'])
@login_required
@admin_required
def settings():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'save_config':
            filepath = request.form.get('filepath')
            content = request.form.get('content')
            success, message = save_config_file(filepath, content)
            flash(message, 'success' if success else 'danger')

        elif action == 'change_root_password':
            current_password = request.form.get('current_password') or ''
            new_password = request.form.get('new_password') or ''
            confirm_password = request.form.get('confirm_password') or ''
            if not current_password or not new_password or not confirm_password:
                flash("All password fields are required.", "danger")
            elif new_password != confirm_password:
                flash("New root password and confirmation do not match.", "danger")
            else:
                ok, msg = change_system_password(
                    'root',
                    new_password,
                    current_password=current_password,
                    verify_current=True,
                    auth_username=session.get('username'),
                )
                flash(msg, "success" if ok else "danger")

        elif action == 'update_settings':
            auto_up = request.form.get('auto_update') == 'on'
            s = get_settings()
            s['auto_update'] = auto_up
            save_settings(s)
            flash("Updater settings saved.", "success")

        elif action == 'check_update':
            info = get_version_info()
            if info.get('update_available'):
                flash(f"Update available: {info['remote']}. Click 'Update Now' to apply.", "info")
            else:
                flash("System is up to date.", "success")

        elif action == 'apply_update':
            success, msg = perform_update()
            if success:
                flash("Update applied! Restarting Lite cPanel...", "success")
                restart_service()
            else:
                flash(msg, "danger")

        elif action == 'update_hostname':
            new_hostname = request.form.get('hostname')
            success, msg = set_server_hostname(new_hostname)
            flash(msg, "success" if success else "danger")

        elif action == 'generate_hostname_ssl':
            hostname = request.form.get('hostname')
            success, msg = generate_hostname_ssl(hostname)
            flash(msg, "success" if success else "danger")

        elif action == 'enable_panel_ssl':
            hostname = request.form.get('hostname')
            success, msg = enable_panel_ssl(hostname)
            flash(msg, "success" if success else "danger")

        return redirect(url_for('system.settings'))

    logs = get_system_logs()
    configs = get_editable_configs()
    
    ver_info = get_version_info()
    updater_settings = get_settings()
    current_hostname = socket.gethostname()

    return render_template('settings.html', 
                           logs=logs, 
                           configs=configs, 
                           ver_info=ver_info, 
                           updater_settings=updater_settings,
                           current_hostname=current_hostname)

@system_bp.route('/settings/edit-config')
@login_required
def edit_config():
    filepath = request.args.get('filepath')
    if not filepath:
        flash("No file specified.", "danger")
        return redirect(url_for('system.settings'))

    success, content = read_config_file(filepath)
    if not success:
        flash(content, "danger")
        return redirect(url_for('system.settings'))
    return render_template('edit_config.html', filepath=filepath, content=content,
                           back_url=url_for('system.settings'), back_label='Back to Settings')


def _os_updates_stream_response(gen):
    return Response(
        stream_with_context(gen),
        mimetype='application/x-ndjson',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
        },
    )


@system_bp.route('/server-updates')
@login_required
@admin_required
def server_updates():
    os_info = get_os_info()
    cached = load_cached_updates()
    if cached is None:
        cached = list_upgradable_packages(run_apt_update=False)
    return render_template(
        'server_updates.html',
        os_info=os_info,
        updates_data=cached,
        autoupdate=get_autoupdate_settings(),
        autoupdate_presets=AUTOUPDATE_SCHEDULE_PRESETS,
    )


@system_bp.route('/server-updates/check', methods=['POST'])
@login_required
@admin_required
def server_updates_check():
    return _os_updates_stream_response(apt_update_stream_generator())


@system_bp.route('/server-updates/upgrade', methods=['POST'])
@login_required
@admin_required
def server_updates_upgrade():
    payload = request.get_json(silent=True) if request.is_json else None
    if payload is None:
        mode = (request.form.get('mode') or 'all').strip().lower()
        raw_pkgs = request.form.getlist('packages')
        if len(raw_pkgs) == 1 and raw_pkgs[0].strip().startswith('['):
            try:
                raw_pkgs = json.loads(raw_pkgs[0])
            except ValueError:
                raw_pkgs = []
    else:
        mode = str(payload.get('mode') or 'all').strip().lower()
        raw_pkgs = payload.get('packages') or []
    return _os_updates_stream_response(apt_upgrade_stream_generator(mode=mode, selected_packages=raw_pkgs))


@system_bp.route('/api/server-updates/status')
@login_required
@admin_required
def server_updates_status():
    cached = load_cached_updates()
    if cached is None:
        cached = list_upgradable_packages(run_apt_update=False)
    return jsonify({
        'success': True,
        'summary': get_os_updates_summary(refresh=False),
        'data': cached,
    })


@system_bp.route('/server-updates/reboot', methods=['POST'])
@login_required
@admin_required
def server_updates_reboot():
    payload = request.get_json(silent=True) if request.is_json else request.form
    confirm = str((payload or {}).get('confirm') or '').strip().upper()
    if confirm != 'REBOOT':
        return jsonify({'success': False, 'message': 'Please type REBOOT to confirm server restart.'}), 400
    ok, msg = trigger_server_reboot(delay_seconds=2)
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 409)


@system_bp.route('/server-updates/auto-settings', methods=['POST'])
@login_required
@admin_required
def server_updates_auto_settings():
    ok, msg = save_autoupdate_settings({
        'enabled': request.form.get('enabled') == '1',
        'schedule_preset': request.form.get('schedule_preset', 'daily_03'),
        'include_kernel': request.form.get('include_kernel') == '1',
        'auto_reboot': request.form.get('auto_reboot') == '1',
        'reboot_window_hour': request.form.get('reboot_window_hour', 3),
        'telegram_bot_token': request.form.get('telegram_bot_token', ''),
        'telegram_chat_id': request.form.get('telegram_chat_id', ''),
        'notify_email': request.form.get('notify_email', ''),
        'smtp_host': request.form.get('smtp_host', ''),
        'smtp_port': request.form.get('smtp_port', 587),
        'smtp_user': request.form.get('smtp_user', ''),
        'smtp_pass': request.form.get('smtp_pass', ''),
        'smtp_tls': request.form.get('smtp_tls') == '1',
    })
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('system.server_updates') + '#autoUpdateCard')


@system_bp.route('/server-updates/test-notify', methods=['POST'])
@login_required
@admin_required
def server_updates_test_notify():
    ok, msg = send_update_notification(
        'Lite cPanel Test Notification',
        f'OS Auto-Update notifications are working on {socket.gethostname()}.',
    )
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@system_bp.route('/admin/logs')
@login_required
@admin_required
def live_logs():
    sources = logs_mgr.get_available_log_sources()
    selected = (request.args.get('source') or (sources[0]['id'] if sources else '')).strip()
    return render_template('live_logs.html', sources=sources, selected_source=selected)


@system_bp.route('/api/admin/logs/tail')
@login_required
@admin_required
def live_logs_tail():
    source_id = request.args.get('source', '')
    lines = request.args.get('lines', 200)
    search = request.args.get('q', '')
    level = request.args.get('level', 'all')
    ok, msg, log_lines = logs_mgr.tail_log_source(source_id, lines=lines, search=search, level=level)
    return jsonify({'success': ok, 'message': msg, 'lines': log_lines}), (200 if ok else 400)


@system_bp.route('/api/admin/logs/stream')
@login_required
@admin_required
def live_logs_stream():
    source_id = request.args.get('source', '')
    lines = request.args.get('lines', 120)
    search = request.args.get('q', '')
    level = request.args.get('level', 'all')
    return _os_updates_stream_response(
        logs_mgr.stream_log_source(source_id, lines=lines, search=search, level=level)
    )


@system_bp.route('/api/admin/logs/download')
@login_required
@admin_required
def live_logs_download():
    source_id = request.args.get('source', '')
    src = logs_mgr.resolve_log_source(source_id)
    if not src:
        flash('Invalid log source.', 'danger')
        return redirect(url_for('system.live_logs'))
    if src['type'] == 'file' and os.path.isfile(src['target']) and not os.path.islink(src['target']):
        return send_file(src['target'], as_attachment=True, download_name=os.path.basename(src['target']))
    ok, msg, log_lines = logs_mgr.tail_log_source(source_id, lines=1000)
    if not ok:
        flash(msg, 'danger')
        return redirect(url_for('system.live_logs', source=source_id))
    safe_name = os.path.basename(src['target']).replace(' ', '_') + '.log'
    return Response(
        "\n".join(log_lines) + "\n",
        mimetype='text/plain',
        headers={'Content-Disposition': f'attachment; filename="{safe_name}"'},
    )
