from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from auth import login_required, admin_required

from hosting_mgr import (
    get_plans, add_plan, delete_plan, get_users, add_user,
    delete_user_with_report, update_plan, update_user_plan,
    update_user_main_domain_type, allocate_nextjs_port, allocate_docker_port,
    change_user_password,
)
from domains_mgr import add_virtual_host
from nextjs_mgr import add_nextjs_app
from docker_mgr import add_docker_app
from ftp_mgr import (
    create_ftp_user, toggle_ftp_user_status, check_pureftpd_installed,
    change_ftp_password, pure_ftp_user_exists,
)
import isolation_mgr

admin_bp = Blueprint('admin', __name__)

@admin_bp.route('/admin/plans', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_plans():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add':
            name = request.form.get('name')
            max_domains = request.form.get('max_domains', 0)
            max_databases = request.form.get('max_databases', 0)
            max_nextjs = request.form.get('max_nextjs', 0)
            max_mongodb = request.form.get('max_mongodb', 0)
            max_docker = request.form.get('max_docker', 0)
            cpu_quota = request.form.get('cpu_quota_percent', 100)
            memory_mb = request.form.get('memory_max_mb', 1024)
            tasks_max = request.form.get('tasks_max', 128)
            io_weight = request.form.get('io_weight', 100)
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = add_plan(
                    name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker,
                    cpu_quota_percent=cpu_quota, memory_max_mb=memory_mb,
                    tasks_max=tasks_max, io_weight=io_weight,
                )
                flash(msg, 'success' if ok else 'danger')
        elif action == 'edit':
            name = request.form.get('name')
            max_domains = request.form.get('max_domains', 0)
            max_databases = request.form.get('max_databases', 0)
            max_nextjs = request.form.get('max_nextjs', 0)
            max_mongodb = request.form.get('max_mongodb', 0)
            max_docker = request.form.get('max_docker', 0)
            cpu_quota = request.form.get('cpu_quota_percent', 100)
            memory_mb = request.form.get('memory_max_mb', 1024)
            tasks_max = request.form.get('tasks_max', 128)
            io_weight = request.form.get('io_weight', 100)
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = update_plan(
                    name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker,
                    cpu_quota_percent=cpu_quota, memory_max_mb=memory_mb,
                    tasks_max=tasks_max, io_weight=io_weight,
                )
                flash(msg, 'success' if ok else 'danger')
        elif action == 'delete':
            name = request.form.get('name')
            ok, msg = delete_plan(name)
            flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin.admin_plans'))
    return render_template('admin_plans.html', plans=get_plans())

@admin_bp.route('/admin/users', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_users():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add':
            username = (request.form.get('username') or '').strip()
            password = request.form.get('password')
            plan = request.form.get('plan')
            main_domain = (request.form.get('main_domain') or '').strip().lower()
            main_domain_type = (request.form.get('main_domain_type') or 'domains').strip() or 'domains'
            
            if not username or not password or not plan or not main_domain:
                flash('All fields are required.', 'danger')
            else:
                ok, msg = add_user(
                    username, password, plan, main_domain,
                    main_domain_type=main_domain_type,
                )
                if ok:
                    # Setup the main domain in the web server according to the selected app type
                    extra_info = ""
                    if main_domain_type == 'nextjs_apps':
                        port = allocate_nextjs_port(main_domain)
                        vh_ok, vh_msg = add_nextjs_app(
                            main_domain, port, role='user', username=username, is_main=True
                        )
                        extra_info = f" Next.js proxy allocated on port {port}."
                    elif main_domain_type == 'docker_apps':
                        port = allocate_docker_port(main_domain)
                        vh_ok, vh_msg = add_docker_app(
                            main_domain, port, role='user', username=username, is_main=True
                        )
                        extra_info = f" Docker proxy allocated on port {port}."
                    else:
                        vh_ok, vh_msg = add_virtual_host(
                            main_domain, role='user', username=username, is_main=True
                        )

                    if not vh_ok:
                        msg = f"User created, but domain setup failed: {vh_msg}"
                        flash(msg, 'warning')
                    else:
                        flash(f"{msg}{extra_info}", 'success')
                        
                        # Auto-create FTP User
                        if check_pureftpd_installed():
                            user_dir = f"/home/{username}/public_html"
                            ftp_ok, ftp_msg = create_ftp_user(username, password, user_dir)
                            if ftp_ok:
                                toggle_ftp_user_status(username, enable=True)
                                flash(f"FTP account '{username}' auto-created and enabled.", 'success')
                            else:
                                flash(f"Failed to auto-create FTP account: {ftp_msg}", 'warning')

                        # Auto-isolate new user when global setting is enabled
                        iso_settings = isolation_mgr.get_isolation_settings()
                        if iso_settings.get('auto_isolate_new_users'):
                            iso_ok, iso_msg = isolation_mgr.migrate_user_isolation(
                                username,
                                strict_php=bool(iso_settings.get('default_strict_php')),
                            )
                            flash(iso_msg, 'success' if iso_ok else 'warning')
                else:
                    flash(msg, 'danger')
        elif action in ('edit_plan', 'edit_user'):
            username = (request.form.get('username') or '').strip()
            plan = request.form.get('plan')
            main_domain_type = request.form.get('main_domain_type')
            if not username or not plan:
                flash("Username and Plan are required.", "danger")
            else:
                ok, msg = update_user_plan(username, plan)
                flash(msg, 'success' if ok else 'danger')
                if ok and main_domain_type:
                    mt_ok, mt_msg = update_user_main_domain_type(username, main_domain_type)
                    flash(mt_msg, 'success' if mt_ok else 'danger')
        elif action == 'change_password':
            username = (request.form.get('username') or '').strip()
            new_password = request.form.get('new_password') or ''
            sync_ftp = request.form.get('sync_ftp') == '1'
            ok, msg = change_user_password(username, new_password)
            flash(msg, 'success' if ok else 'danger')
            if ok and sync_ftp and pure_ftp_user_exists(username):
                ftp_ok, ftp_msg = change_ftp_password(username, new_password)
                if ftp_ok:
                    flash(f"Matching FTP/SFTP password for '{username}' was also updated.", 'success')
                else:
                    flash(f"Panel password updated, but FTP sync failed: {ftp_msg}", 'warning')
        elif action == 'delete':
            username = (request.form.get('username') or '').strip()
            ok, msg, report = delete_user_with_report(username)
            flash(msg, 'success' if ok else 'danger')
            if ok and report.get('warnings'):
                flash(f"Some cleanup warnings occurred: {'; '.join(report['warnings'])}", 'warning')
        return redirect(url_for('admin.admin_users'))
    return render_template(
        'admin_users.html',
        users=get_users(),
        plans=get_plans(),
        ftp_installed=check_pureftpd_installed(),
    )


@admin_bp.route('/admin/isolation', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_isolation():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'apply_host_hardening':
            ok, msg = isolation_mgr.apply_host_hardening()
            flash(msg, 'success' if ok else 'warning')
        elif action == 'save_settings':
            auto_iso = request.form.get('auto_isolate_new_users') == '1'
            strict_php = request.form.get('default_strict_php') == '1'
            ok, msg = isolation_mgr.save_isolation_settings(
                auto_isolate_new_users=auto_iso,
                default_strict_php=strict_php,
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'isolate_user':
            username = (request.form.get('username') or '').strip()
            strict_php = request.form.get('strict_php') == '1'
            ok, msg = isolation_mgr.migrate_user_isolation(username, strict_php=strict_php)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'revert_user':
            username = (request.form.get('username') or '').strip()
            ok, msg = isolation_mgr.revert_user_isolation(username)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'isolate_all':
            strict_php = request.form.get('strict_php') == '1'
            ok, msg = isolation_mgr.migrate_all_users_isolation(strict_php=strict_php)
            flash(msg, 'success' if ok else 'warning')
        elif action == 'repair_isolated':
            ok, msg = isolation_mgr.repair_all_isolated_php_fpm()
            flash(msg, 'success' if ok else 'danger')
        elif action == 'restart_user_php_fpm':
            username = (request.form.get('username') or '').strip()
            php_version = (request.form.get('php_version') or '').strip() or None
            ok, msg = isolation_mgr.restart_user_php_fpm_service(username, version=php_version)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'restart_all_php_fpm':
            cnt = isolation_mgr.reload_all_user_php_fpm(version=None, restart=True)
            if cnt > 0:
                flash(f"Restarted {cnt} active isolated PHP-FPM service(s) successfully.", 'success')
            else:
                flash("No active isolated lite-php-fpm services were found to restart.", 'warning')
        return redirect(url_for('admin.admin_isolation'))

    overview = isolation_mgr.get_isolation_overview()
    return render_template('admin_isolation.html', overview=overview)
