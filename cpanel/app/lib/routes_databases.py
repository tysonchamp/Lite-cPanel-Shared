import os
import re
import uuid
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from auth import login_required
from security_mgr import validate_input

from database_mgr import (
    SYSTEM_USERS,
    IMPORT_STAGING_DIR,
    get_databases,
    get_database_details,
    create_database,
    delete_database,
    setup_phpmyadmin_signon,
    change_user_password,
    update_user_host,
    attach_user_to_db,
    set_user_permissions,
    detach_user_from_db,
    get_all_mysql_users,
    delete_mysql_user,
    get_all_users_details,
    resolve_import_source_path,
    list_importable_home_files,
    start_database_import_job,
    get_import_job_status,
    get_mysql_slowlog_global_status,
    set_mysql_slowlog_global,
    sync_mysql_slow_logs,
    clear_global_mysql_slowlog,
    get_mysql_slowlog_db_list,
    set_db_slowlog_enabled,
    read_db_slowlog,
    clear_db_slowlog,
    resolve_db_slowlog_download_path,
    get_mysql_live_processlist,
    kill_mysql_process,
)

from mongodb_mgr import (check_mongodb_installed, install_mongodb, get_databases as get_mongo_dbs,
                         create_database as create_mongo_db, delete_database as delete_mongo_db,
                         change_user_password as change_mongo_pass,
                         check_mongo_express_installed, install_mongo_express,
                         get_mongo_express_status, restart_mongo_express,
                         get_mongo_express_credentials)

databases_bp = Blueprint('databases', __name__)
_MYSQL_HOST_RE = re.compile(r'^[a-zA-Z0-9_\.\-:%]+$')


@databases_bp.route('/databases', methods=['GET', 'POST'])
@login_required
def databases():
    role = session.get('role')
    username = session.get('username')

    if request.method == 'POST':
        action = request.form.get('action')
        target_user = (request.form.get('db_user') or '').strip().lower()
        if target_user and target_user in [s.lower() for s in SYSTEM_USERS]:
            flash("Protected system accounts (mysql, mariadb.sys, admin, root) cannot be modified or deleted.", "danger")
            return redirect(url_for('databases.databases'))

        if action == 'create':
            db_name = (request.form.get('db_name') or '').strip()
            db_user = (request.form.get('db_user') or '').strip()
            db_pass = request.form.get('db_pass')

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.databases'))

            success, message = create_database(db_name, db_user, db_pass, role, username)
            flash(message, 'success' if success else 'danger')

        elif action == 'delete':
            db_name = (request.form.get('db_name') or '').strip()
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.databases'))
            success, message = delete_database(db_name, role=role, username=username)
            flash(message, 'success' if success else 'danger')

        elif action == 'change_password':
            db_user = (request.form.get('db_user') or '').strip()
            host = (request.form.get('host') or 'localhost').strip()
            new_pw = request.form.get('new_password') or ''
            v, e = validate_input(db_user, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.databases'))
            if not host or not _MYSQL_HOST_RE.match(host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))
            if not new_pw:
                flash("New password cannot be empty.", "danger")
                return redirect(url_for('databases.databases'))
            success, message = change_user_password(db_user, host, new_pw, role=role, username=username)
            flash(message, 'success' if success else 'danger')

        elif action == 'update_host':
            db_name = (request.form.get('db_name') or '').strip()
            db_user = (request.form.get('db_user') or '').strip()
            old_host = (request.form.get('old_host') or '').strip()
            new_host = (request.form.get('new_host') or '').strip()
            if db_name:
                v, e = validate_input(db_name, 'db_name')
                if not v:
                    flash(f"Validation failed: {e}", "danger")
                    return redirect(url_for('databases.databases'))
            v2, e2 = validate_input(db_user, 'username')
            if not v2:
                flash(f"Validation failed: {e2}", "danger")
                return redirect(url_for('databases.databases'))
            if not old_host or not _MYSQL_HOST_RE.match(old_host) or not new_host or not _MYSQL_HOST_RE.match(new_host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))
            success, message = update_user_host(db_name, db_user, old_host, new_host, role=role, username=username)
            flash(message, 'success' if success else 'danger')

        elif action == 'attach_user':
            db_name = (request.form.get('db_name') or '').strip()
            db_user = (request.form.get('db_user') or '').strip()
            db_pass = request.form.get('db_pass')
            host = (request.form.get('host') or 'localhost').strip()
            permission = (request.form.get('permission') or 'readonly').strip()

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.databases'))
            if not host or not _MYSQL_HOST_RE.match(host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))
            if permission not in ('readonly', 'readwrite'):
                flash("Invalid permission selected. Must be Read Only or Read & Write.", "danger")
                return redirect(url_for('databases.databases'))

            success, message = attach_user_to_db(
                db_name, db_user, host, db_pass or None, permission, role=role, username=username
            )
            flash(message, 'success' if success else 'danger')

        elif action == 'set_permissions':
            db_name = (request.form.get('db_name') or '').strip()
            db_user = (request.form.get('db_user') or '').strip()
            host = (request.form.get('host') or '').strip()
            permission = (request.form.get('permission') or 'readonly').strip()

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.databases'))
            if not host or not _MYSQL_HOST_RE.match(host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))
            if permission not in ('readonly', 'readwrite'):
                flash("Invalid permission selected. Must be Read Only or Read & Write.", "danger")
                return redirect(url_for('databases.databases'))

            success, message = set_user_permissions(db_name, db_user, host, permission, role=role, username=username)
            flash(message, 'success' if success else 'danger')

        elif action == 'detach_user':
            db_name = (request.form.get('db_name') or '').strip()
            db_user = (request.form.get('db_user') or '').strip()
            host = (request.form.get('host') or '').strip()
            delete_user = request.form.get('delete_user') == '1'

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.databases'))
            if not host or not _MYSQL_HOST_RE.match(host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))

            success, message = detach_user_from_db(
                db_name, db_user, host, delete_user=delete_user, role=role, username=username
            )
            flash(message, 'success' if success else 'danger')

        elif action == 'delete_user':
            db_user = (request.form.get('db_user') or '').strip()
            host = (request.form.get('host') or '').strip()

            v, e = validate_input(db_user, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.databases'))
            if not host or not _MYSQL_HOST_RE.match(host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases.databases'))

            success, message = delete_mysql_user(db_user, host, role=role, username=username)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('databases.databases'))

    db_details = get_database_details(role, username)
    existing_users = get_all_mysql_users(role, username)
    all_users = get_all_users_details(role, username)
    all_dbs = [db['name'] for db in db_details]
    home_sql_files = list_importable_home_files(username) if (role == 'user' and username) else []
    return render_template(
        'databases.html',
        db_details=db_details,
        existing_users=existing_users,
        all_users=all_users,
        all_dbs=all_dbs,
        home_sql_files=home_sql_files,
        user_prefix=f"{username}_" if (role == 'user' and username) else "",
    )


@databases_bp.route('/databases/slow-logs', methods=['GET', 'POST'])
@login_required
def databases_slow_logs():
    role = session.get('role')
    username = session.get('username')

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'save_mysql_slowlog_global':
            if role != 'admin':
                flash("Access denied. Only the root user can configure global MySQL slow query logging.", "danger")
                return redirect(url_for('databases.databases_slow_logs'))
            enabled = request.form.get('slow_query_log') == '1'
            lqt = request.form.get('long_query_time', '2').strip()
            not_idx = request.form.get('log_queries_not_using_indexes') == '1'
            ok, message = set_mysql_slowlog_global(enabled, long_query_time=lqt, log_queries_not_using_indexes=not_idx)
            flash(message, 'success' if ok else 'danger')

        elif action == 'sync_mysql_slowlogs':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('databases.databases_slow_logs'))
            ok, _, message = sync_mysql_slow_logs()
            flash(message, 'success' if ok else 'danger')

        elif action == 'clear_mysql_slowlog_global':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('databases.databases_slow_logs'))
            ok, message = clear_global_mysql_slowlog()
            flash(message, 'success' if ok else 'danger')

        elif action == 'toggle_db_slowlog':
            db_name = (request.form.get('db_name') or '').strip()
            enabled = request.form.get('enabled') == '1'
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.databases_slow_logs'))
            ok, message = set_db_slowlog_enabled(db_name, enabled, role=role, username=username)
            flash(message, 'success' if ok else 'danger')

        elif action == 'clear_db_slowlog':
            db_name = (request.form.get('db_name') or '').strip()
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.databases_slow_logs'))
            ok, message = clear_db_slowlog(db_name, role=role, username=username)
            flash(message, 'success' if ok else 'danger')

        return redirect(url_for('databases.databases_slow_logs'))

    mysql_slow_global = get_mysql_slowlog_global_status()
    mysql_slow_dbs = get_mysql_slowlog_db_list(role=role, username=username)
    return render_template(
        'databases_slowlogs.html',
        is_admin=(role == 'admin'),
        mysql_slow_global=mysql_slow_global,
        mysql_slow_dbs=mysql_slow_dbs,
    )


@databases_bp.route('/databases/slow-logs/download/<db_name>')
@login_required
def databases_slowlog_download(db_name):
    role = session.get('role')
    username = session.get('username')
    v, e = validate_input(db_name, 'db_name')
    if not v:
        flash(f"Validation failed: {e}", "danger")
        return redirect(url_for('databases.databases_slow_logs'))
    ok, log_path, msg = resolve_db_slowlog_download_path(db_name, role=role, username=username)
    if not ok:
        flash(msg, "danger")
        return redirect(url_for('databases.databases_slow_logs'))
    return send_file(log_path, as_attachment=True, download_name=os.path.basename(log_path))


@databases_bp.route('/databases/live')
@login_required
def databases_live():
    role = session.get('role')
    username = session.get('username')
    live_data = get_mysql_live_processlist(role=role, username=username, include_sleep=True)
    return render_template(
        'databases_live.html',
        is_admin=(role == 'admin'),
        live_data=live_data,
    )


@databases_bp.route('/api/databases/live')
@login_required
def api_databases_live():
    role = session.get('role')
    username = session.get('username')
    include_sleep = request.args.get('sleep', '1') != '0'
    live_data = get_mysql_live_processlist(role=role, username=username, include_sleep=include_sleep)
    return jsonify({'success': True, 'data': live_data})


@databases_bp.route('/api/databases/kill', methods=['POST'])
@login_required
def api_databases_kill():
    role = session.get('role')
    username = session.get('username')
    data = request.get_json(silent=True) or request.form
    process_id = data.get('process_id')
    mode = (data.get('mode') or 'query').strip()
    ok, message = kill_mysql_process(process_id, mode=mode, role=role, username=username)
    return jsonify({'success': ok, 'message': message}), (200 if ok else 400)


@databases_bp.route('/api/databases/slowlog')
@login_required
def api_databases_slowlog():
    role = session.get('role')
    username = session.get('username')
    db_name = (request.args.get('db_name') or '').strip()
    v, e = validate_input(db_name, 'db_name')
    if not v:
        return jsonify({'success': False, 'message': f"Validation failed: {e}"}), 400
    ok, content, path = read_db_slowlog(db_name, role=role, username=username)
    return jsonify({'success': ok, 'content': content, 'path': path}), (200 if ok else 403)


@databases_bp.route('/databases/import', methods=['POST'])
@login_required
def databases_import():
    role = session.get('role')
    username = session.get('username')
    wants_json = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or request.accept_mimetypes.best == 'application/json'
    )

    def _err(msg, status=400):
        if wants_json:
            return jsonify({'ok': False, 'error': msg}), status
        flash(msg, 'danger')
        return redirect(url_for('databases.databases'))

    db_name = (request.form.get('db_name') or '').strip()
    v, e = validate_input(db_name, 'db_name')
    if not v:
        return _err(f"Validation failed: {e}")

    import_mode = (request.form.get('import_mode') or 'upload').strip()
    continue_on_error = request.form.get('continue_on_error') == '1'
    disable_fk = request.form.get('disable_fk') == '1'

    if import_mode == 'server_path':
        raw_path = (request.form.get('server_path') or '').strip()
        ok_p, source_path, p_err = resolve_import_source_path(raw_path, role=role, username=username)
        if not ok_p:
            return _err(p_err)
        cleanup_source = False
        display_name = os.path.basename(source_path)
    else:
        uploaded = request.files.get('sql_file')
        if not uploaded or not uploaded.filename:
            return _err("Please select a .sql, .sql.gz, .gz, or .zip file to upload.")
        orig_name = os.path.basename(uploaded.filename)
        low = orig_name.lower()
        if low.endswith('.sql.gz'):
            ext = '.sql.gz'
        elif low.endswith('.sql'):
            ext = '.sql'
        elif low.endswith('.gz'):
            ext = '.gz'
        elif low.endswith('.zip'):
            ext = '.zip'
        else:
            return _err("Unsupported file format. Allowed: .sql, .sql.gz, .gz, .zip.")

        os.makedirs(IMPORT_STAGING_DIR, exist_ok=True)
        staged_name = f"import_{uuid.uuid4().hex}{ext}"
        source_path = os.path.join(IMPORT_STAGING_DIR, staged_name)
        uploaded.save(source_path)
        cleanup_source = True
        display_name = orig_name

    ok_job, job_id, job_msg = start_database_import_job(
        db_name=db_name,
        source_path=source_path,
        display_name=display_name,
        role=role,
        username=username,
        continue_on_error=continue_on_error,
        disable_fk=disable_fk,
        cleanup_source=cleanup_source,
    )
    if not ok_job:
        return _err(job_msg, status=403 if 'Access denied' in job_msg else 400)

    if wants_json:
        return jsonify({'ok': True, 'job_id': job_id, 'message': job_msg})
    flash(f"Database import started for '{db_name}' ({display_name}). Refresh in a moment to verify tables.", 'info')
    return redirect(url_for('databases.databases'))


@databases_bp.route('/databases/import-status/<job_id>')
@login_required
def databases_import_status(job_id):
    role = session.get('role')
    username = session.get('username')
    job = get_import_job_status(job_id, role=role, username=username)
    if not job:
        return jsonify({'ok': False, 'error': 'Import job not found.'}), 404
    return jsonify({'ok': True, 'job': job})

@databases_bp.route('/mongodb', methods=['GET', 'POST'])
@login_required
def mongodb_route():
    role = session.get('role')
    username = session.get('username')
    is_installed = check_mongodb_installed()
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'install':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('databases.mongodb_route'))
            success, msg = install_mongodb()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('databases.mongodb_route'))
            
        if not is_installed:
            flash("MongoDB is not installed.", "danger")
            return redirect(url_for('databases.mongodb_route'))
            
        if action == 'create':
            db_name = request.form.get('db_name')
            db_user = request.form.get('db_user')
            db_pass = request.form.get('db_pass')
            
            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.mongodb_route'))
                
            success, message = create_mongo_db(db_name, db_user, db_pass, role, username)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'delete':
            db_name = request.form.get('db_name')
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases.mongodb_route'))
            success, message = delete_mongo_db(db_name, role, username)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'change_password':
            db_name = request.form.get('db_name')
            db_user = request.form.get('db_user')
            new_pass = request.form.get('new_password')
            
            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases.mongodb_route'))
                
            if role == 'user':
                if not db_name.startswith(f"{username}_"):
                    flash("Access denied.", "danger")
                    return redirect(url_for('databases.mongodb_route'))
                    
            success, message = change_mongo_pass(db_name, db_user, new_pass)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'install_express':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('databases.mongodb_route'))
            success, msg = install_mongo_express()
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'restart_express':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('databases.mongodb_route'))
            success, msg = restart_mongo_express()
            flash(msg, 'success' if success else 'danger')
            
        return redirect(url_for('databases.mongodb_route'))

    db_details = get_mongo_dbs(role, username) if is_installed else []
    me_installed = check_mongo_express_installed()
    me_status = get_mongo_express_status() if is_installed else 'not_installed'
    me_creds = get_mongo_express_credentials() if (me_status == 'active' and role == 'admin') else {}
    
    return render_template(
        'mongodb.html', 
        is_installed=is_installed, 
        db_details=db_details,
        me_installed=me_installed,
        me_status=me_status,
        me_creds=me_creds
    )

@databases_bp.route('/phpmyadmin-login')
@login_required
def phpmyadmin_login():
    """Simple redirect to phpMyAdmin without auto-login."""
    host = request.host.split(':')[0]
    return redirect(f"http://{host}/phpmyadmin/")


@databases_bp.route('/databases/maintenance', methods=['GET', 'POST'])
@login_required
def databases_maintenance():
    if session.get('role') != 'admin':
        flash("Admin access required.", "danger")
        return redirect(url_for('databases.databases'))

    import db_maintenance_mgr

    active_tab = (request.values.get('tab') or 'digest').strip().lower()
    if active_tab not in ('digest', 'optimize', 'schedule'):
        active_tab = 'digest'

    maint_results = None
    if request.method == 'POST':
        action = (request.form.get('action') or '').strip()
        if action == 'run_maintenance':
            target_db = (request.form.get('target_db') or 'all').strip()
            do_opt = request.form.get('do_optimize') == '1'
            do_ana = request.form.get('do_analyze') == '1'
            do_rep = request.form.get('do_repair') == '1'
            if not (do_opt or do_ana or do_rep):
                flash("Select at least one maintenance operation (Optimize, Analyze, or Repair).", "warning")
            else:
                ok, summary, maint_results = db_maintenance_mgr.run_table_maintenance(
                    target_db=target_db, do_optimize=do_opt, do_analyze=do_ana, do_repair=do_rep
                )
                flash(summary, 'success' if ok else 'warning')
                active_tab = 'optimize'
        elif action == 'save_schedule':
            ok, msg = db_maintenance_mgr.save_settings({
                'enabled': request.form.get('enabled') == '1',
                'schedule_preset': request.form.get('schedule_preset', 'weekly_sun_03'),
                'do_optimize': request.form.get('do_optimize') == '1',
                'do_analyze': request.form.get('do_analyze') == '1',
                'do_repair': request.form.get('do_repair') == '1',
            })
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('databases.databases_maintenance', tab='schedule'))

    digest = db_maintenance_mgr.build_slow_query_digest()
    cfg = db_maintenance_mgr.get_settings()
    all_dbs = get_databases() or []
    return render_template(
        'databases_maintenance.html',
        active_tab=active_tab,
        digest=digest,
        cfg=cfg,
        presets=db_maintenance_mgr.SCHEDULE_PRESETS,
        all_dbs=all_dbs,
        maint_results=maint_results,
    )
