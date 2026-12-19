import os
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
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
            disk_soft_mb = request.form.get('disk_soft_mb', 0) or 0
            disk_hard_mb = request.form.get('disk_hard_mb', 0) or 0
            inode_soft = request.form.get('inode_soft', 0) or 0
            inode_hard = request.form.get('inode_hard', 0) or 0
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = add_plan(
                    name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker,
                    cpu_quota_percent=cpu_quota, memory_max_mb=memory_mb,
                    tasks_max=tasks_max, io_weight=io_weight,
                    disk_soft_mb=disk_soft_mb, disk_hard_mb=disk_hard_mb,
                    inode_soft=inode_soft, inode_hard=inode_hard,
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
            disk_soft_mb = request.form.get('disk_soft_mb', 0) or 0
            disk_hard_mb = request.form.get('disk_hard_mb', 0) or 0
            inode_soft = request.form.get('inode_soft', 0) or 0
            inode_hard = request.form.get('inode_hard', 0) or 0
            if not name:
                flash('Plan name is required.', 'danger')
            else:
                ok, msg = update_plan(
                    name, max_domains, max_databases, max_nextjs, max_mongodb, max_docker,
                    cpu_quota_percent=cpu_quota, memory_max_mb=memory_mb,
                    tasks_max=tasks_max, io_weight=io_weight,
                    disk_soft_mb=disk_soft_mb, disk_hard_mb=disk_hard_mb,
                    inode_soft=inode_soft, inode_hard=inode_hard,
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

                        # Apply plan disk & inode quota defaults if configured
                        try:
                            import quota_mgr
                            pinfo = (get_plans() or {}).get(plan) or {}
                            ds = int(pinfo.get('disk_soft_mb') or 0)
                            dh = int(pinfo.get('disk_hard_mb') or 0)
                            ino_s = int(pinfo.get('inode_soft') or 0)
                            ino_h = int(pinfo.get('inode_hard') or 0)
                            if ds or dh or ino_s or ino_h:
                                quota_mgr.set_user_quota(username, ds, dh, ino_s, ino_h)
                        except Exception:
                            pass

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
                if ok:
                    try:
                        import quota_mgr
                        pinfo = (get_plans() or {}).get(plan) or {}
                        quota_mgr.set_user_quota(
                            username,
                            int(pinfo.get('disk_soft_mb') or 0),
                            int(pinfo.get('disk_hard_mb') or 0),
                            int(pinfo.get('inode_soft') or 0),
                            int(pinfo.get('inode_hard') or 0),
                        )
                    except Exception:
                        pass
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
        elif action in ('suspend_user', 'unsuspend_user'):
            from hosting_mgr import set_user_suspended
            username = (request.form.get('username') or '').strip()
            reason = (request.form.get('suspend_reason') or '').strip()
            ok, msg = set_user_suspended(username, suspended=(action == 'suspend_user'), reason=reason)
            flash(msg, 'success' if ok else 'danger')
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


@admin_bp.route('/admin/security', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_security():
    import login_security_mgr

    client_ip = login_security_mgr.get_client_ip(request)
    actor = session.get('username') or 'admin'

    if request.method == 'POST':
        action = (request.form.get('action') or '').strip()
        active_tab = (request.form.get('tab') or 'audit').strip()
        if active_tab not in ('audit', 'bans', 'allowlist', 'settings'):
            active_tab = 'audit'

        if action == 'ban_ip':
            ip = (request.form.get('ip') or '').strip()
            reason = (request.form.get('reason') or 'Manual ban').strip()
            dur = request.form.get('duration_minutes', '60')
            ok, msg = login_security_mgr.ban_ip(
                ip, reason=reason, duration_minutes=dur, source='manual', actor=actor
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'unban_ip':
            ip = (request.form.get('ip') or '').strip()
            ok, msg = login_security_mgr.unban_ip(ip, actor=actor)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'add_allowlist':
            entry = (request.form.get('entry') or '').strip()
            label = (request.form.get('label') or '').strip()
            ok, msg = login_security_mgr.add_allowlist_entry(entry, label=label, added_by=actor)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'remove_allowlist':
            entry = (request.form.get('entry') or '').strip()
            ok, msg = login_security_mgr.remove_allowlist_entry(entry, current_admin_ip=client_ip)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'toggle_allowlist_enforcement':
            enable = request.form.get('admin_ip_allowlist_enabled') == '1'
            ok, msg = login_security_mgr.save_settings(
                {'admin_ip_allowlist_enabled': enable}, current_admin_ip=client_ip
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'save_settings':
            payload = {
                'brute_force_enabled': request.form.get('brute_force_enabled') == '1',
                'max_attempts': request.form.get('max_attempts', 5),
                'window_minutes': request.form.get('window_minutes', 15),
                'ban_duration_minutes': request.form.get('ban_duration_minutes', 60),
                'csf_ban_enabled': request.form.get('csf_ban_enabled') == '1',
                'fail2ban_log_enabled': request.form.get('fail2ban_log_enabled') == '1',
                'admin_ip_allowlist_enabled': request.form.get('admin_ip_allowlist_enabled') == '1',
                'allowlist_scope': request.form.get('allowlist_scope', 'admin_only'),
                'trust_proxy_headers': request.form.get('trust_proxy_headers') == '1',
                'auto_whitelist_on_login': request.form.get('auto_whitelist_on_login') == '1',
                'retention_days': request.form.get('retention_days', 90),
            }
            ok, msg = login_security_mgr.save_settings(payload, current_admin_ip=client_ip)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'apply_fail2ban':
            ok, msg = login_security_mgr.apply_fail2ban_integration()
            flash(msg, 'success' if ok else 'danger')
        elif action == 'remove_fail2ban':
            ok, msg = login_security_mgr.remove_fail2ban_integration()
            flash(msg, 'success' if ok else 'danger')
        elif action == 'clear_logs':
            days_raw = (request.form.get('older_than_days') or '').strip()
            days = int(days_raw) if days_raw.isdigit() else None
            ok, msg = login_security_mgr.clear_audit_logs(older_than_days=days)
            flash(msg, 'success' if ok else 'danger')

        return redirect(url_for('admin.admin_security', tab=active_tab))

    active_tab = (request.args.get('tab') or 'audit').strip()
    if active_tab not in ('audit', 'bans', 'allowlist', 'settings'):
        active_tab = 'audit'

    event_filter = (request.args.get('event') or 'all').strip()
    search = (request.args.get('q') or '').strip()

    settings = login_security_mgr.get_settings()
    allowlist = login_security_mgr.get_allowlist_entries()
    current_ip_allowed = login_security_mgr.is_ip_in_allowlist(client_ip, [r['entry'] for r in allowlist])

    return render_template(
        'admin_security.html',
        active_tab=active_tab,
        client_ip=client_ip,
        current_ip_allowed=current_ip_allowed,
        summary=login_security_mgr.get_security_summary(),
        settings=settings,
        audit_logs=login_security_mgr.get_audit_logs(limit=200, event_filter=event_filter, search=search),
        event_filter=event_filter,
        search=search,
        banned_ips=login_security_mgr.get_banned_ips(),
        allowlist=allowlist,
        fail2ban_snippets=login_security_mgr.get_fail2ban_snippets(),
        fail2ban_status=login_security_mgr.get_fail2ban_status(),
    )


@admin_bp.route('/admin/cluster', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_cluster():
    import cluster_mgr

    if request.method == 'POST':
        action = (request.form.get('action') or '').strip()
        if action == 'add_node':
            auth_type = (request.form.get('auth_type') or 'migration_key').strip()
            secret = request.form.get('ssh_password', '') if auth_type == 'password' else (
                request.form.get('custom_key', '') if auth_type == 'custom_key' else ''
            )
            ok, msg = cluster_mgr.add_node(
                name=request.form.get('name'),
                host=request.form.get('host'),
                ssh_port=request.form.get('ssh_port', 22),
                ssh_user=request.form.get('ssh_user', 'root'),
                panel_port=request.form.get('panel_port', 2083),
                auth_type=auth_type,
                secret=secret,
                tags=request.form.get('tags', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'delete_node':
            ok, msg = cluster_mgr.delete_node(request.form.get('node_id'))
            flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin.admin_cluster'))

    nodes = cluster_mgr.list_nodes()
    local_metrics = cluster_mgr.get_local_node_metrics()
    _, pubkey_path = cluster_mgr.get_migration_pubkey_info()
    pubkey_text = ''
    if os.path.isfile(pubkey_path):
        try:
            with open(pubkey_path, 'r', encoding='utf-8') as f:
                pubkey_text = f.read().strip()
        except OSError:
            pass

    online_count = 1 + sum(1 for n in nodes if n.get('last_status') == 'online')
    offline_count = sum(1 for n in nodes if n.get('last_status') == 'offline')
    total_users = local_metrics.get('users', 0) + sum((n.get('metrics') or {}).get('users', 0) for n in nodes)
    total_pending = local_metrics.get('pending_updates', 0) + sum((n.get('metrics') or {}).get('pending_updates', 0) for n in nodes)

    return render_template(
        'admin_cluster.html',
        local_metrics=local_metrics,
        nodes=nodes,
        pubkey_text=pubkey_text,
        fleet_summary={
            'total_nodes': 1 + len(nodes),
            'online': online_count,
            'offline': offline_count,
            'total_users': total_users,
            'pending_updates': total_pending,
        },
    )


@admin_bp.route('/api/admin/cluster/check', methods=['POST'])
@login_required
@admin_required
def api_cluster_check():
    import cluster_mgr
    node_id = (request.json or {}).get('node_id') if request.is_json else request.form.get('node_id')
    ok, err, metrics = cluster_mgr.check_node_health(node_id)
    return jsonify({'success': ok, 'error': err, 'metrics': metrics}), (200 if ok else 502)


@admin_bp.route('/api/admin/cluster/action', methods=['POST'])
@login_required
@admin_required
def api_cluster_action():
    import cluster_mgr
    payload = request.get_json(silent=True) if request.is_json else request.form
    node_id = (payload or {}).get('node_id')
    action = (payload or {}).get('action')
    ok, msg = cluster_mgr.run_node_action(node_id, action)
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@admin_bp.route('/admin/branding', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_branding():
    import branding_mgr

    if request.method == 'POST':
        action = (request.form.get('action') or 'save').strip()
        if action == 'reset':
            ok, msg = branding_mgr.save_branding(branding_mgr.DEFAULT_BRANDING, remove_logo=True)
            flash('Branding reset to defaults.' if ok else msg, 'success' if ok else 'danger')
        else:
            ok, msg = branding_mgr.save_branding(
                {
                    'panel_name': request.form.get('panel_name', 'Lite cPanel'),
                    'login_title': request.form.get('login_title', 'Welcome Back'),
                    'login_banner': request.form.get('login_banner', ''),
                    'accent_color': request.form.get('accent_color', '#2563eb'),
                    'default_theme': request.form.get('default_theme', 'light'),
                    'footer_text': request.form.get('footer_text', ''),
                },
                logo_file=request.files.get('logo_file'),
                remove_logo=(request.form.get('remove_logo') == '1'),
            )
            flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('admin.admin_branding'))

    return render_template('admin_branding.html', bcfg=branding_mgr.get_branding())


@admin_bp.route('/admin/monitors')
@login_required
@admin_required
def admin_monitors():
    import monitor_mgr

    data = monitor_mgr.load_monitor_cache()
    if data is None:
        # Show discovered domains cleanly without blocking initial page load on slow external probes
        discovered = monitor_mgr.discover_hosted_domains()
        items = [
            {
                'domain': d['domain'],
                'type': d['type'],
                'owner': d['owner'],
                'uptime_status': 'pending',
                'http_code': 0,
                'latency_ms': None,
                'ssl_status': 'pending',
                'ssl_days_left': None,
                'ssl_expires_at': '',
                'ssl_issuer': '',
                'checked_at': 'Never',
                'error': '',
            }
            for d in discovered
        ]
        data = {
            'checked_at': 'Never',
            'summary': {
                'total': len(items),
                'up': 0,
                'warn': 0,
                'down': 0,
                'ssl_valid': 0,
                'ssl_expiring': 0,
                'ssl_expired': 0,
                'ssl_missing': 0,
            },
            'items': items,
        }
    return render_template('admin_monitors.html', monitor_data=data)


@admin_bp.route('/api/admin/monitors/check', methods=['POST'])
@login_required
@admin_required
def api_monitors_check():
    import monitor_mgr

    payload = request.get_json(silent=True) if request.is_json else request.form
    target = str((payload or {}).get('domain') or '').strip() or None
    result = monitor_mgr.run_monitor_checks(target_domain=target)
    return jsonify({'success': True, 'data': result})


@admin_bp.route('/admin/quotas', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_quotas():
    import quota_mgr

    if request.method == 'POST':
        action = (request.form.get('action') or 'set_quota').strip()
        username = (request.form.get('username') or '').strip()
        if action == 'set_quota':
            ok, msg = quota_mgr.set_user_quota(
                username,
                disk_soft_mb=request.form.get('disk_soft_mb', 0),
                disk_hard_mb=request.form.get('disk_hard_mb', 0),
                inode_soft=request.form.get('inode_soft', 0),
                inode_hard=request.form.get('inode_hard', 0),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'clear_quota':
            ok, msg = quota_mgr.set_user_quota(username, 0, 0, 0, 0)
            flash(msg, 'success' if ok else 'danger')
        elif action == 'setup_kernel_quotas':
            ok, msg, needs_reboot = quota_mgr.enable_kernel_quotas()
            if ok and needs_reboot:
                flash(msg, 'warning')
            else:
                flash(msg, 'success' if ok else 'danger')
        elif action == 'sync_all_quotas':
            ok, msg = quota_mgr.apply_all_saved_quotas()
            flash(msg, 'success' if ok else 'warning')
        return redirect(url_for('admin.admin_quotas'))

    report = quota_mgr.get_all_users_quota_report()
    return render_template('admin_quotas.html', report=report)
