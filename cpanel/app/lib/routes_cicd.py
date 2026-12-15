"""Flask Blueprint routes for Git CI/CD & Continuous Deployment."""

import os
import re
import secrets
import threading
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from auth import login_required

from cicd_mgr import (
    get_cicd_repos, get_cicd_repo, save_cicd_repo, delete_cicd_repo,
    generate_deploy_key, run_deployment_pipeline, get_deploy_logs,
    verify_webhook_signature, get_available_targets,
    is_path_allowed_for_user, infer_owner_from_target_dir, user_owns_repo,
)

cicd_bp = Blueprint('cicd', __name__)


@cicd_bp.route('/cicd', methods=['GET', 'POST'])
@login_required
def cicd_route():
    role = session.get('role', 'user')
    username = session.get('username')

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            name = (request.form.get('name') or '').strip()
            app_type = (request.form.get('app_type') or 'domain').strip()
            target_dir = (request.form.get('target_dir') or '').strip()
            repo_url = (request.form.get('repo_url') or '').strip()
            branch = (request.form.get('branch') or 'main').strip() or 'main'
            auth_type = (request.form.get('auth_type') or 'public').strip()
            auth_token = (request.form.get('auth_token') or '').strip()
            auto_deploy = request.form.get('auto_deploy') == 'true'
            initial_deploy = request.form.get('initial_deploy') == 'true'
            build_cmd = (request.form.get('build_cmd') or '').strip()
            pm2_name = (request.form.get('pm2_name') or '').strip() or name
            post_deploy_cmd = (request.form.get('post_deploy_cmd') or '').strip()

            if not name or not target_dir or not repo_url:
                flash("Project name, target directory, and repository URL are required.", "danger")
                return redirect(url_for('cicd.cicd_route'))

            if app_type not in ('nextjs', 'docker', 'domain', 'php'):
                flash("Invalid application type.", "danger")
                return redirect(url_for('cicd.cicd_route'))

            abs_target_dir = os.path.abspath(target_dir)
            if role != 'admin':
                if app_type == 'docker':
                    flash("Access denied: Docker CI/CD requires administrator privileges.", "danger")
                    return redirect(url_for('cicd.cicd_route'))
                if not is_path_allowed_for_user(username, abs_target_dir):
                    flash(f"Access denied: target directory must be inside /home/{username}/public_html.", "danger")
                    return redirect(url_for('cicd.cicd_route'))
                owner = username
            else:
                owner = infer_owner_from_target_dir(abs_target_dir) or 'root'

            repo_id = re.sub(r'[^a-zA-Z0-9_-]', '_', name).lower() or 'repo'
            existing_repos = get_cicd_repos()
            if repo_id in existing_repos:
                repo_id = f"{repo_id}_{secrets.token_hex(3)}"

            webhook_token = secrets.token_urlsafe(24)
            webhook_secret = (request.form.get('webhook_secret') or '').strip() or secrets.token_hex(20)

            deploy_key_path = None
            public_key = None
            if auth_type == 'ssh':
                deploy_key_path, public_key = generate_deploy_key(repo_id, owner=owner)

            repo_config = {
                'repo_id': repo_id,
                'owner': owner,
                'name': name,
                'app_type': app_type,
                'target_dir': abs_target_dir,
                'repo_url': repo_url,
                'branch': branch,
                'auth_type': auth_type,
                'deploy_key_path': deploy_key_path,
                'public_key': public_key,
                'auth_token': auth_token,
                'webhook_token': webhook_token,
                'webhook_secret': webhook_secret,
                'auto_deploy': auto_deploy,
                'build_cmd': build_cmd,
                'pm2_name': pm2_name,
                'post_deploy_cmd': post_deploy_cmd,
                'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'last_status': 'idle',
                'last_deployed_at': None,
                'last_duration': None,
                'last_trigger': None,
                'last_commit': {},
            }

            ok, msg = save_cicd_repo(repo_config)
            if ok:
                flash(f"Repository '{name}' connected successfully!", "success")
                if initial_deploy:
                    threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Initial Deploy'), daemon=True).start()
                    flash("Initial deployment triggered in the background. Check logs for progress.", "info")
            else:
                flash(f"Failed to save repository: {msg}", "danger")

            return redirect(url_for('cicd.cicd_route'))

        elif action == 'update_secret':
            repo_id = request.form.get('repo_id')
            new_secret = (request.form.get('webhook_secret') or '').strip()
            repo = get_cicd_repo(repo_id, role=role, username=username)
            if not repo:
                flash("Repository not found or access denied.", "danger")
                return redirect(url_for('cicd.cicd_route'))
            repo['webhook_secret'] = new_secret
            save_cicd_repo(repo)
            flash("Webhook secret updated successfully!", "success")
            return redirect(url_for('cicd.cicd_route'))

        elif action == 'update_settings':
            repo_id = request.form.get('repo_id')
            repo = get_cicd_repo(repo_id, role=role, username=username)
            if not repo:
                flash("Repository not found or access denied.", "danger")
                return redirect(url_for('cicd.cicd_route'))

            new_url = (request.form.get('repo_url') or '').strip()
            new_branch = (request.form.get('branch') or '').strip()
            auth_type = (request.form.get('auth_type') or 'public').strip()
            auth_token = (request.form.get('auth_token') or '').strip()
            webhook_secret = (request.form.get('webhook_secret') or '').strip()

            if new_url:
                repo['repo_url'] = new_url
            if new_branch:
                repo['branch'] = new_branch
            repo['auth_type'] = auth_type
            owner = repo.get('owner') or infer_owner_from_target_dir(repo.get('target_dir', '')) or 'root'
            if auth_type == 'token':
                if auth_token:
                    repo['auth_token'] = auth_token
            elif auth_type == 'ssh':
                if not repo.get('deploy_key_path') or not os.path.exists(repo.get('deploy_key_path', '')):
                    key_path, pub_key = generate_deploy_key(repo_id, owner=owner)
                    repo['deploy_key_path'] = key_path
                    repo['public_key'] = pub_key

            repo['webhook_secret'] = webhook_secret
            repo['post_deploy_cmd'] = (request.form.get('post_deploy_cmd') or '').strip()
            save_cicd_repo(repo)
            flash(f"Settings and credentials for '{repo.get('name')}' updated successfully!", "success")
            return redirect(url_for('cicd.cicd_route'))

        elif action == 'deploy':
            repo_id = request.form.get('repo_id')
            repo = get_cicd_repo(repo_id, role=role, username=username)
            if not repo:
                flash("Repository not found or access denied.", "danger")
                return redirect(url_for('cicd.cicd_route'))

            threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Dashboard Manual'), daemon=True).start()
            flash(f"Deployment started for {repo.get('name')}! You can monitor live logs.", "success")
            return redirect(url_for('cicd.cicd_route'))

        elif action == 'delete':
            repo_id = request.form.get('repo_id')
            ok, msg = delete_cicd_repo(repo_id, role=role, username=username)
            flash(msg, "success" if ok else "danger")
            return redirect(url_for('cicd.cicd_route'))

    repos = get_cicd_repos(role=role, username=username)
    available_targets = get_available_targets(role=role, username=username)

    auto_deploy_count = sum(1 for r in repos.values() if r.get('auto_deploy'))
    success_count = sum(1 for r in repos.values() if r.get('last_status') == 'success')
    ssh_keys_count = sum(1 for r in repos.values() if r.get('auth_type') == 'ssh')
    webhook_base_url = f"{request.scheme}://{request.host}/api/webhook/"

    return render_template(
        'cicd.html',
        repos=repos,
        available_targets=available_targets,
        auto_deploy_count=auto_deploy_count,
        success_count=success_count,
        ssh_keys_count=ssh_keys_count,
        webhook_base_url=webhook_base_url,
    )


@cicd_bp.route('/cicd/logs/<repo_id>')
@login_required
def cicd_logs_api(repo_id):
    role = session.get('role', 'user')
    username = session.get('username')
    repo = get_cicd_repo(repo_id, role=role, username=username)
    if not repo:
        return jsonify({'status': 'unknown', 'logs': 'Repository not found or access denied.'}), 404
    logs = get_deploy_logs(repo_id)
    return jsonify({
        'status': repo.get('last_status', 'idle'),
        'logs': logs,
    })


@cicd_bp.route('/cicd/quick-pull', methods=['POST'])
@login_required
def cicd_quick_pull():
    role = session.get('role', 'user')
    username = session.get('username')
    domain = (request.form.get('domain') or '').strip()
    repos = get_cicd_repos(role=role, username=username)

    target_repo = None
    for r in repos.values():
        tdir = (r.get('target_dir') or '').rstrip('/')
        if r.get('name') == domain or (domain and (tdir.endswith('/' + domain) or tdir == domain)):
            target_repo = r
            break

    # Fallback: match user's main domain pointing to /home/<username>/public_html
    if not target_repo and domain:
        for r in repos.values():
            if r.get('name') == domain or (role == 'user' and user_owns_repo(r, username) and r.get('pm2_name') == domain):
                target_repo = r
                break

    if target_repo:
        repo_id = target_repo.get('repo_id')
        threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Quick Pull'), daemon=True).start()
        flash(f"Deployment triggered for {target_repo.get('name')}! Check Git CI/CD logs.", "success")
    else:
        flash(f"No Git repository linked to '{domain}' yet. Visit Git CI/CD to connect your repository.", "warning")

    return redirect(request.referrer or url_for('cicd.cicd_route'))


@cicd_bp.route('/api/webhook/<token>', methods=['POST'])
def git_webhook_api(token):
    repos = get_cicd_repos()
    repo = None
    for r in repos.values():
        if r.get('webhook_token') == token:
            repo = r
            break

    if not repo:
        return jsonify({'error': 'Webhook target not found'}), 404

    if not repo.get('auto_deploy', True):
        return jsonify({'message': 'Auto-deploy disabled for this repository'}), 200

    is_valid, reason = verify_webhook_signature(repo, request)
    if not is_valid:
        return jsonify({'error': f"Signature verification failed: {reason}"}), 403

    if request.headers.get('X-GitHub-Event') == 'ping':
        return jsonify({'message': 'Pong! Webhook connected successfully.'}), 200

    payload = request.get_json(silent=True) or {}
    ref = payload.get('ref', '')
    tracked_branch = repo.get('branch', 'main')

    if ref:
        expected_ref = f"refs/heads/{tracked_branch}"
        if ref != expected_ref:
            return jsonify({
                'message': f"Ignored: Push was to '{ref}', repository is tracking '{expected_ref}'."
            }), 200

    repo_id = repo.get('repo_id')
    threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Webhook (Git Push)'), daemon=True).start()

    return jsonify({
        'status': 'queued',
        'message': f"Deployment queued for {repo.get('name')}",
    }), 200

