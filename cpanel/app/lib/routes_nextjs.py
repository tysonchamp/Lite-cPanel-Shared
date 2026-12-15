from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from auth import login_required
from security_mgr import validate_input, check_dns_resolution
import os
import subprocess
import logging

from nextjs_mgr import get_nextjs_apps, add_nextjs_app, toggle_nextjs_app, delete_nextjs_app
from domains_mgr import get_port80_webserver
from process_mgr import is_pm2_installed, start_nextjs_app, manage_process, run_npm_command, list_processes, get_process_logs
from hosting_mgr import allocate_nextjs_port, get_nextjs_port, get_user_data, get_users, get_owner_of_resource
import isolation_mgr

nextjs_bp = Blueprint('nextjs', __name__)

def _resolve_nextjs_owner(domain, role, username):
    if role == 'user':
        return username
    owner = get_owner_of_resource('nextjs_apps', domain)
    if owner:
        return owner
    for uname, udata in get_users().items():
        if udata.get('main_domain') == domain and udata.get('main_domain_type', 'domains') == 'nextjs_apps':
            return uname
    return None


@nextjs_bp.route('/nextjs', methods=['GET', 'POST'])
@login_required
def nextjs():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            domain = request.form.get('domain')
            
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('nextjs.nextjs'))

            port = allocate_nextjs_port(domain)

            success, message = add_nextjs_app(domain, port, session.get('role'), session.get('username'))
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'toggle':
            domain = request.form.get('domain')
            enable_str = request.form.get('enable')
            enable = enable_str.lower() == 'true'

            success, message = toggle_nextjs_app(domain, enable)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'delete':
            domain = (request.form.get('domain') or '').strip()
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('nextjs.nextjs'))
            success, message = delete_nextjs_app(domain, session.get('role'), session.get('username'))
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'ssl_generate':
            domain = request.form.get('domain')
            servers = request.form.get('servers', '')
            try:
                detected = get_port80_webserver(domain)
                if detected == 'nginx':
                    plugin = '--nginx'
                elif detected == 'apache':
                    plugin = '--apache'
                else:
                    plugin = '--nginx' if 'Nginx' in servers and 'Apache' not in servers else '--apache'
                
                logging.info(f"Generating SSL (Next.js) for {domain} using {plugin} (detected: {detected})")
                
                domain_args = ['-d', domain]
                if check_dns_resolution(f"www.{domain}"):
                    domain_args.extend(['-d', f'www.{domain}'])
                
                cmd = ['certbot', plugin] + domain_args + ['--non-interactive', '--agree-tos', '-m', f'admin@{domain}']
                result = subprocess.run(cmd, capture_output=True, text=True)
                if result.returncode == 0:
                    flash(f"SSL Certificate generated successfully for {domain}!", 'success')
                else:
                    flash(f"SSL Generation failed: {result.stderr}", 'danger')
            except Exception as e:
                flash(f"Error during SSL setup: {str(e)}", 'danger')

        elif action == 'ssl_renew':
            try:
                result = subprocess.run(['certbot', 'renew', '--non-interactive'], capture_output=True, text=True)
                if result.returncode == 0:
                    flash("Certificates renewed successfully. " + result.stdout, 'success')
                else:
                    flash(f"Renewal issue: {result.stderr}", 'danger')
            except Exception as e:
                flash(f"Error during renewal: {str(e)}", 'danger')

        return redirect(url_for('nextjs.nextjs'))

    nextjs_apps = get_nextjs_apps(session.get('role'), session.get('username'))
    return render_template('nextjs.html', nextjs_apps=nextjs_apps)

@nextjs_bp.route('/processes', methods=['GET', 'POST'])
@login_required
def process_manager():
    pm2_ready = is_pm2_installed()
    role = session.get('role')
    username = session.get('username')
    configured_apps = get_nextjs_apps(role, username)
    allowed_domains = {app['domain'] for app in configured_apps}

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'install_pm2':
            if role != 'admin':
                flash("Access denied.", "danger")
                return redirect(url_for('nextjs.process_manager'))

        elif action == 'add_app':
            domain = request.form.get('domain')
            if not domain:
                flash("Domain is required.", "danger")
                return redirect(url_for('nextjs.process_manager'))

            port = get_nextjs_port(domain)
            if not port:
                flash("Port not found for this domain. Did you add it in the Next.js apps section?", "danger")
                return redirect(url_for('nextjs.process_manager'))

            target_app = next((app for app in configured_apps if app['domain'] == domain), None)
            if not target_app:
                flash("Invalid domain selected or you do not have permission for this domain.", "danger")
                return redirect(url_for('nextjs.process_manager'))

            path = target_app['path']
            owner = _resolve_nextjs_owner(domain, role, username)
            if owner and isolation_mgr.is_user_isolated(owner):
                success, msg = isolation_mgr.provision_user_nextjs_service(owner, domain, path, port)
            else:
                success, msg = start_nextjs_app(path, domain, port)
            flash(msg, 'success' if success else 'danger')

        elif action in ['stop', 'restart', 'delete', 'start']:
            name = request.form.get('name') or ''
            if role == 'user' and name not in allowed_domains:
                flash("Access denied: you do not own this process.", "danger")
                return redirect(url_for('nextjs.process_manager'))

            unit_path = f"{isolation_mgr.SYSTEMD_UNIT_DIR}/{isolation_mgr.get_user_nextjs_service_name(name)}"
            if os.path.exists(unit_path):
                success, msg = isolation_mgr.manage_user_nextjs_service(name, action)
            else:
                success, msg = manage_process(action, name)
            flash(msg, 'success' if success else 'danger')

        elif action in ['npm_install', 'npm_clean_install', 'npm_build']:
            domain = request.form.get('domain')
            target_app = next((app for app in configured_apps if app['domain'] == domain), None)
            if not target_app:
                flash("Invalid domain selected or you do not have permission for this domain.", "danger")
                return redirect(url_for('nextjs.process_manager'))

            path = target_app['path']
            owner = _resolve_nextjs_owner(domain, role, username)
            if action == 'npm_install':
                cmd = 'install'
            elif action == 'npm_clean_install':
                cmd = 'clean install'
            else:
                cmd = 'run build'
            success, msg = run_npm_command(path, cmd, username=owner)
            flash(msg, 'success' if success else 'danger')

        return redirect(url_for('nextjs.process_manager'))

    raw_processes = list_processes()
    if role == 'user':
        processes = [p for p in raw_processes if p.get('name') in allowed_domains]
    else:
        processes = list(raw_processes)

    seen_names = {p.get('name') for p in processes}
    iso_services = isolation_mgr.list_user_nextjs_services(username=username if role == 'user' else None)
    for svc in iso_services:
        if svc['name'] in seen_names:
            continue
        processes.append({
            'name': svc['name'],
            'pid': svc['port'] or '-',
            'pm_id': 'systemd',
            'pm2_env': {
                'status': 'online' if svc['status'] == 'active' else 'stopped',
                'pm_uptime': 0,
            },
            'monit': {'cpu': 0, 'memory': 0},
        })

    # If user has isolated systemd services, allow viewing processes even without PM2
    if processes and not pm2_ready:
        pm2_ready = True

    return render_template('processes.html', pm2_ready=pm2_ready, processes=processes, configured_apps=configured_apps)


@nextjs_bp.route('/api/processes/logs/<name>')
@login_required
def api_process_logs(name):
    role = session.get('role')
    username = session.get('username')
    if role == 'user':
        allowed_domains = {app['domain'] for app in get_nextjs_apps(role, username)}
        if name not in allowed_domains:
            return jsonify({'logs': 'Access denied.'}), 403

    unit_path = f"{isolation_mgr.SYSTEMD_UNIT_DIR}/{isolation_mgr.get_user_nextjs_service_name(name)}"
    if os.path.exists(unit_path):
        logs = isolation_mgr.get_user_nextjs_service_logs(name)
    else:
        logs = get_process_logs(name)
    return jsonify({'logs': logs})
