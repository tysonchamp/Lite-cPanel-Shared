from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from auth import login_required, admin_required

from hosting_mgr import (
    get_plans, add_plan, delete_plan, get_users, add_user,
    delete_user_with_report, update_plan, update_user_plan,
    change_user_password,
)
from domains_mgr import add_virtual_host
from ftp_mgr import (
    create_ftp_user, toggle_ftp_user_status, check_pureftpd_installed,
    change_ftp_password, pure_ftp_user_exists,
)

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
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = add_plan(name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker)
                flash(msg, 'success' if ok else 'danger')
        elif action == 'edit':
            name = request.form.get('name')
            max_domains = request.form.get('max_domains', 0)
            max_databases = request.form.get('max_databases', 0)
            max_nextjs = request.form.get('max_nextjs', 0)
            max_mongodb = request.form.get('max_mongodb', 0)
            max_docker = request.form.get('max_docker', 0)
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = update_plan(name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker)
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
            username = request.form.get('username')
            password = request.form.get('password')
            plan = request.form.get('plan')
            main_domain = request.form.get('main_domain')
            
            if not username or not password or not plan or not main_domain:
                flash('All fields are required.', 'danger')
            else:
                ok, msg = add_user(username, password, plan, main_domain)
                if ok:
                    # Setup the main domain for the user in the web server
                    vh_ok, vh_msg = add_virtual_host(main_domain, role='user', username=username, is_main=True)
                    if not vh_ok:
                        msg = f"User created, but domain setup failed: {vh_msg}"
                        flash(msg, 'warning')
                    else:
                        flash(msg, 'success')
                        
                        # Auto-create FTP User
                        if check_pureftpd_installed():
                            user_dir = f"/home/{username}/public_html"
                            ftp_ok, ftp_msg = create_ftp_user(username, password, user_dir)
                            if ftp_ok:
                                toggle_ftp_user_status(username, enable=True)
                                flash(f"FTP account '{username}' auto-created and enabled.", 'success')
                            else:
                                flash(f"Failed to auto-create FTP account: {ftp_msg}", 'warning')
                else:
                    flash(msg, 'danger')
        elif action == 'edit_plan':
            username = request.form.get('username')
            plan = request.form.get('plan')
            if not username or not plan:
                flash("Username and Plan are required.", "danger")
            else:
                ok, msg = update_user_plan(username, plan)
                flash(msg, 'success' if ok else 'danger')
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
