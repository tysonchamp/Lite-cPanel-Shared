from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from auth import login_required, admin_required
from security_mgr import validate_input, is_safe_path, python_grep, check_dns_resolution
import os
import subprocess
import logging

from domains_mgr import get_virtual_hosts, add_virtual_host, toggle_virtual_host, delete_virtual_host, get_port80_webserver
from hosting_mgr import can_add_resource, add_user_resource, remove_user_resource

domains_bp = Blueprint('domains', __name__)

@domains_bp.route('/domains', methods=['GET', 'POST'])
@login_required
def domains():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            domain = request.form.get('domain')
            
            # SECURITY: Domain regex validation
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('domains.domains'))

            # Resource Limits Check
            if session.get('role') != 'admin':
                if not can_add_resource(session.get('username'), 'domains'):
                    flash("You have reached your maximum domain limit for your plan.", "danger")
                    return redirect(url_for('domains.domains'))

            success, message = add_virtual_host(domain, session.get('role'), session.get('username'))
            if success:
                if session.get('role') != 'admin':
                    add_user_resource(session.get('username'), 'domains', domain)
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'toggle':
            domain = request.form.get('domain')
            enable_str = request.form.get('enable')
            enable = enable_str.lower() == 'true'

            success, message = toggle_virtual_host(domain, enable)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'delete':
            domain = (request.form.get('domain') or '').strip()
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('domains.domains'))

            success, message = delete_virtual_host(domain, session.get('role'), session.get('username'))
            flash(message, 'success' if success else 'danger')

        elif action == 'ssl_generate':
            domain = request.form.get('domain')
            servers = request.form.get('servers', '')
            try:
                # Automatically choose plugin based on which webserver is on port 80
                detected = get_port80_webserver(domain)
                if detected == 'nginx':
                    plugin = '--nginx'
                elif detected == 'apache':
                    plugin = '--apache'
                else:
                    plugin = '--nginx' if 'Nginx' in servers and 'Apache' not in servers else '--apache'
                
                logging.info(f"Generating SSL for {domain} using {plugin} (detected: {detected})")
                
                domain_args = ['-d', domain]
                if check_dns_resolution(f"www.{domain}"):
                    domain_args.extend(['-d', f'www.{domain}'])
                else:
                    logging.info(f"Skipping www.{domain} as it does not resolve in DNS.")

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

        return redirect(url_for('domains.domains'))

    vhosts = get_virtual_hosts(session.get('role'), session.get('username'))
    return render_template('domains.html', vhosts=vhosts)

@domains_bp.route('/domains/logs/<domain>')
@login_required
def domain_logs(domain):
    """Page view: discover all log files for the given domain."""
    available_logs = {}

    for suffix, label in [('_error.log', 'Apache Error'), ('_access.log', 'Apache Access'),
                          ('_ssl_error.log', 'Apache SSL Error'), ('_ssl_access.log', 'Apache SSL Access')]:
        path = f'/var/log/apache2/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path

    for path, label in [('/var/log/apache2/error.log',  'Apache Error (Global)'),
                        ('/var/log/apache2/access.log', 'Apache Access (Global)')]:
        if os.path.exists(path):
            available_logs[label] = f'__apache_filter__:{path}'

    for suffix, label in [('_error.log', 'Nginx Error'), ('_access.log', 'Nginx Access')]:
        path = f'/var/log/nginx/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path

    for path, label in [('/var/log/nginx/error.log',  'Nginx Error (Global, filtered)'),
                        ('/var/log/nginx/access.log', 'Nginx Access (Global, filtered)')]:
        if os.path.exists(path):
            available_logs[label] = f'__nginx_filter__:{path}'

    return render_template('domain_logs.html', domain=domain, available_logs=available_logs)

@domains_bp.route('/domains/logs/<domain>/fetch')
@login_required
def domain_logs_fetch(domain):
    """JSON API: return the last N lines of a given log file for this domain."""
    log_key  = request.args.get('log', '')
    lines    = request.args.get('lines', '100')

    available_logs = {}
    for suffix, label in [('_error.log', 'Apache Error'), ('_access.log', 'Apache Access'),
                          ('_ssl_error.log', 'Apache SSL Error'), ('_ssl_access.log', 'Apache SSL Access')]:
        path = f'/var/log/apache2/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path
    for path, label in [('/var/log/apache2/error.log',  'Apache Error (Global)'),
                        ('/var/log/apache2/access.log', 'Apache Access (Global)')]:
        if os.path.exists(path):
            available_logs[label] = f'__apache_filter__:{path}'
    for suffix, label in [('_error.log', 'Nginx Error'), ('_access.log', 'Nginx Access')]:
        path = f'/var/log/nginx/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path
    for path, label in [('/var/log/nginx/error.log',  'Nginx Error (Global, filtered)'),
                        ('/var/log/nginx/access.log', 'Nginx Access (Global, filtered)')]:
        if os.path.exists(path):
            available_logs[label] = f'__nginx_filter__:{path}'

    if log_key not in available_logs:
        return jsonify({'error': 'Invalid log file selected.'}), 400

    try:
        lines_int = max(1, min(int(lines), 5000))
    except ValueError:
        lines_int = 100

    path = available_logs.get(log_key)
    if not path:
         return jsonify({'error': 'Invalid log file.'}), 400

    real_path = path.split(':', 1)[1] if ':' in path else path
    
    if not is_safe_path(real_path):
        return jsonify({'error': 'Access denied: Path is not in the allowed log directory list.'}), 403

    try:
        content = python_grep(real_path, domain, lines_int)
        if not content or not content.strip():
            content = '(Log is empty or has no matching entries yet.)'
        return jsonify({'content': content, 'path': real_path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@domains_bp.route('/domains/edit-vhost')
@login_required
@admin_required
def edit_vhost():
    """Dedicated editor for Apache/Nginx vhost config files, accessed from the Domains page."""
    filepath = request.args.get('filepath', '')
    if not filepath:
        flash("No file specified.", "danger")
        return redirect(url_for('domains.domains'))

    source = request.args.get('source', 'domains')
    back_url = url_for('nextjs.nextjs') if source == 'nextjs' else url_for('domains.domains')
    back_label = 'Back to Next.js Apps' if source == 'nextjs' else 'Back to Domains'

    if not is_safe_path(filepath):
        flash("Access denied: that file is not in an allowed directory.", "danger")
        return redirect(back_url)

    if not os.path.exists(filepath):
        flash(f"File not found: {filepath}", "danger")
        return redirect(back_url)

    try:
        with open(filepath, 'r') as f:
            content = f.read()
    except Exception as e:
        flash(str(e), "danger")
        return redirect(back_url)

    return render_template('edit_config.html', filepath=filepath, content=content,
                           back_url=back_url, back_label=back_label,
                           save_url=url_for('domains.save_vhost', source=source))

@domains_bp.route('/domains/save-vhost', methods=['POST'])
@login_required
@admin_required
def save_vhost():
    """Save handler for vhost files edited from the Domains page."""
    filepath = request.form.get('filepath', '')
    content  = request.form.get('content', '')

    source = request.args.get('source', 'domains')
    back_url = url_for('nextjs.nextjs') if source == 'nextjs' else url_for('domains.domains')

    if not is_safe_path(filepath):
        flash("Access denied: cannot save to that directory.", "danger")
        return redirect(back_url)

    try:
        with open(filepath, 'w') as f:
            f.write(content)
        if 'apache2' in filepath:
            subprocess.run(['systemctl', 'reload', 'apache2'], capture_output=True)
        elif 'nginx' in filepath:
            subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True)
        flash("Virtual host config saved and service reloaded.", "success")
    except Exception as e:
        flash(str(e), "danger")

    return redirect(back_url)


@domains_bp.route('/domains/rules', methods=['GET', 'POST'])
@login_required
def domain_rules():
    import webrules_mgr

    role = session.get('role')
    username = session.get('username')
    owned_vhosts = get_virtual_hosts(role, username)
    owned_domains = [v['domain'] for v in owned_vhosts]

    if not owned_domains:
        flash("No web domains found for this account yet.", "info")
        return redirect(url_for('domains.domains'))

    selected_domain = (request.values.get('domain') or owned_domains[0]).strip().lower()
    if selected_domain not in owned_domains:
        flash("Access denied: you do not own that domain.", "danger")
        return redirect(url_for('domains.domain_rules', domain=owned_domains[0]))

    active_tab = (request.values.get('tab') or 'redirects').strip().lower()
    if active_tab not in ('redirects', 'errors', 'hotlink', 'auth', 'maintenance'):
        active_tab = 'redirects'

    if request.method == 'POST':
        action = (request.form.get('action') or '').strip()
        if action == 'add_redirect':
            ok, msg = webrules_mgr.add_redirect(
                selected_domain,
                request.form.get('source_path', ''),
                request.form.get('target_url', ''),
                status_code=request.form.get('status_code', 301),
                preserve_query=(request.form.get('preserve_query') == '1'),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'delete_redirect':
            ok, msg = webrules_mgr.delete_redirect(
                selected_domain,
                request.form.get('source_path', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'save_errors':
            ok, msg = webrules_mgr.save_error_pages(selected_domain, request.form)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'save_hotlink':
            ok, msg = webrules_mgr.save_hotlink_protection(
                selected_domain,
                enabled=(request.form.get('hotlink_enabled') == '1'),
                extensions=request.form.get('extensions', ''),
                allowed_domains_raw=request.form.get('allowed_domains', ''),
                allow_empty_referer=(request.form.get('allow_empty_referer') == '1'),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'add_auth_user':
            ok, msg = webrules_mgr.add_protected_dir_user(
                selected_domain,
                request.form.get('dir_path', ''),
                request.form.get('realm', 'Restricted Area'),
                request.form.get('auth_user', ''),
                request.form.get('auth_password', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'remove_auth_user':
            ok, msg = webrules_mgr.remove_protected_dir_user(
                selected_domain,
                request.form.get('dir_path', ''),
                auth_user=(request.form.get('auth_user') or '').strip() or None,
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'save_maintenance':
            ok, msg = webrules_mgr.save_maintenance_mode(
                selected_domain,
                enabled=(request.form.get('maintenance_enabled') == '1'),
                message=request.form.get('maintenance_message', ''),
                retry_after=request.form.get('retry_after', 3600),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'toggle_maintenance':
            cur = webrules_mgr.get_domain_rules(selected_domain)['maintenance']
            next_en = request.form.get('enable') == '1'
            ok, msg = webrules_mgr.save_maintenance_mode(
                selected_domain,
                enabled=next_en,
                message=cur.get('message', ''),
                retry_after=cur.get('retry_after', 3600),
            )
            flash(msg, 'success' if ok else 'danger')
            if request.form.get('return_to') == 'domains':
                return redirect(url_for('domains.domains'))
        return redirect(url_for('domains.domain_rules', domain=selected_domain, tab=active_tab))

    rules = webrules_mgr.get_domain_rules(selected_domain)
    return render_template(
        'domain_rules.html',
        owned_domains=owned_domains,
        selected_domain=selected_domain,
        active_tab=active_tab,
        rules=rules,
        error_codes=webrules_mgr.ERROR_CODES,
    )
