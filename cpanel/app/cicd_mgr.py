"""Git CI/CD, webhook verification, deploy keys, and isolated build pipelines."""

import os
import re
import json
import time
import hmac
import hashlib
import shutil
import logging
import threading
import subprocess
import pwd
import grp
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if os.geteuid() == 0:
    CICD_DIR = '/var/lib/lite-cpanel/cicd'
else:
    CICD_DIR = os.path.join(BASE_DIR, 'data', 'cicd')

REPOS_FILE = os.path.join(CICD_DIR, 'repos.json')
KEYS_DIR = os.path.join(CICD_DIR, 'keys')
LOGS_DIR = os.path.join(CICD_DIR, 'logs')

DEPLOYMENT_LOCKS = {}
GLOBAL_LOCK = threading.Lock()
_USERNAME_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')


def _ensure_directories():
    """Ensure required CI/CD storage directories exist with safe multi-tenant permissions."""
    try:
        os.makedirs(CICD_DIR, exist_ok=True)
        os.makedirs(KEYS_DIR, exist_ok=True)
        os.makedirs(LOGS_DIR, exist_ok=True)
        if os.geteuid() == 0:
            # Traverse-only (+x) so isolated user git processes can read only their own 0600 keys
            os.chmod(CICD_DIR, 0o711)
            os.chmod(KEYS_DIR, 0o711)
            os.chmod(LOGS_DIR, 0o750)
    except Exception as e:
        logging.error(f"Error initializing CI/CD directories: {e}")


def is_path_allowed_for_user(username, target_dir):
    """Returns True iff `target_dir` resides strictly inside `/home/<username>/public_html`."""
    if not username or not _USERNAME_RE.match(username) or not target_dir:
        return False
    base_dir = os.path.abspath(f"/home/{username}/public_html")
    cand = os.path.abspath(target_dir)
    try:
        return os.path.commonpath([base_dir, cand]) == base_dir
    except ValueError:
        return False


def user_owns_repo(repo, username):
    """Checks whether a shared hosting user owns a given CI/CD repository entry."""
    if not repo or not username:
        return False
    if repo.get('owner') == username:
        return True
    return is_path_allowed_for_user(username, repo.get('target_dir', ''))


def infer_owner_from_target_dir(target_dir):
    """Infers shared user owner from `/home/<user>/...` or FTP/vhost metadata."""
    if not target_dir:
        return None
    abs_path = os.path.abspath(target_dir)
    parts = [p for p in abs_path.split(os.sep) if p]
    if len(parts) >= 2 and parts[0] == 'home' and _USERNAME_RE.match(parts[1]):
        if os.path.isdir(os.path.join('/home', parts[1])):
            return parts[1]
    return None


def get_cicd_repos(role='admin', username=None):
    """Returns dictionary of CI/CD repositories filtered by role/username."""
    _ensure_directories()
    if not os.path.exists(REPOS_FILE):
        return {}
    try:
        with open(REPOS_FILE, 'r') as f:
            repos = json.load(f)
    except Exception as e:
        logging.error(f"Failed to load repos.json: {e}")
        return {}

    if role == 'user':
        if not username:
            return {}
        return {k: v for k, v in repos.items() if user_owns_repo(v, username)}
    return repos


def get_cicd_repo(repo_id, role='admin', username=None):
    """Returns configuration for a single repository (if permitted), or None."""
    repos = get_cicd_repos(role=role, username=username)
    return repos.get(repo_id)


def save_cicd_repo(repo_data):
    """Saves or updates a repository configuration."""
    _ensure_directories()
    with GLOBAL_LOCK:
        repos = get_cicd_repos()
        repo_id = repo_data.get('repo_id')
        if not repo_id:
            return False, "Repository ID is required."
        repos[repo_id] = repo_data
        try:
            with open(REPOS_FILE, 'w') as f:
                json.dump(repos, f, indent=4)
            if os.geteuid() == 0:
                os.chmod(REPOS_FILE, 0o600)
            return True, "Repository saved successfully."
        except Exception as e:
            return False, f"Failed to save repository config: {str(e)}"


def delete_cicd_repo(repo_id, role='admin', username=None):
    """Deletes a repository configuration and removes associated deploy keys & logs."""
    _ensure_directories()
    with GLOBAL_LOCK:
        repos = get_cicd_repos()
        if repo_id not in repos:
            return False, "Repository not found."

        repo = repos[repo_id]
        if role == 'user' and not user_owns_repo(repo, username):
            return False, "Access denied: you do not own this repository."

        key_path = repo.get('deploy_key_path')
        if key_path and os.path.exists(key_path):
            try:
                os.remove(key_path)
                if os.path.exists(key_path + ".pub"):
                    os.remove(key_path + ".pub")
            except Exception:
                pass

        log_file = os.path.join(LOGS_DIR, f"deploy_{repo_id}.log")
        if os.path.exists(log_file):
            try:
                os.remove(log_file)
            except Exception:
                pass

        del repos[repo_id]
        try:
            with open(REPOS_FILE, 'w') as f:
                json.dump(repos, f, indent=4)
            return True, f"Repository {repo.get('name', repo_id)} unlinked successfully."
        except Exception as e:
            return False, f"Failed to delete repository config: {str(e)}"


def generate_deploy_key(repo_id, owner=None):
    """
    Generates a dedicated SSH ed25519 keypair for a repository.
    When `owner` is a non-root shared user, scopes private key ownership to that user (0600).
    Returns (private_key_path, public_key_content).
    """
    _ensure_directories()
    key_path = os.path.join(KEYS_DIR, f"id_deploy_{repo_id}")
    pub_path = key_path + ".pub"

    if not (os.path.exists(key_path) and os.path.exists(pub_path)):
        try:
            cmd = ['ssh-keygen', '-t', 'ed25519', '-f', key_path, '-N', '', '-C', f"lite-cpanel-deploy-{repo_id}"]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                cmd = ['ssh-keygen', '-t', 'rsa', '-b', '4096', '-f', key_path, '-N', '', '-C', f"lite-cpanel-deploy-{repo_id}"]
                subprocess.run(cmd, check=True, capture_output=True, text=True)
        except Exception as e:
            logging.error(f"Failed to generate deploy key for {repo_id}: {e}")
            return None, None

    try:
        os.chmod(key_path, 0o600)
        os.chmod(pub_path, 0o644)
        if os.geteuid() == 0 and owner and owner != 'root':
            try:
                pw = pwd.getpwnam(owner)
                os.chown(key_path, pw.pw_uid, pw.pw_gid)
                os.chown(pub_path, pw.pw_uid, pw.pw_gid)
            except KeyError:
                pass
        with open(pub_path, 'r') as f:
            pub_key = f.read().strip()
        return key_path, pub_key
    except Exception as e:
        logging.error(f"Failed to read deploy key for {repo_id}: {e}")
        return None, None


def _get_exec_context(repo, owner_user=None):
    """
    Builds `(env, run_kwargs)` for git/build commands.
    When `owner_user` is a shared Linux user, drops privileges to that user's UID/GID
    and isolates HOME/cache directories inside `/home/<owner_user>`.
    """
    env = os.environ.copy()
    extra_paths = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]

    if not owner_user or owner_user == 'root':
        nvm_dir = os.path.expanduser("~/.nvm")
        if os.path.exists(nvm_dir):
            versions_dir = os.path.join(nvm_dir, 'versions', 'node')
            if os.path.exists(versions_dir):
                for v in sorted(os.listdir(versions_dir), reverse=True):
                    node_bin = os.path.join(versions_dir, v, 'bin')
                    if os.path.exists(node_bin):
                        extra_paths.insert(0, node_bin)
                        break

    env["PATH"] = ":".join(extra_paths) + ":" + env.get("PATH", "")
    env["GIT_TERMINAL_PROMPT"] = "0"

    run_kwargs = {}
    if owner_user and owner_user != 'root':
        try:
            import isolation_mgr
            ok_node, node_bin = isolation_mgr.ensure_system_node_runtime()
            if ok_node and node_bin:
                node_dir = os.path.dirname(node_bin)
                env["PATH"] = f"{node_dir}:/usr/local/bin:/usr/bin:/bin"
        except Exception:
            pass

        try:
            pw = pwd.getpwnam(owner_user)
            user_home = f"/home/{owner_user}"
            env["HOME"] = user_home
            env["NPM_CONFIG_CACHE"] = os.path.join(user_home, ".npm")
            env["COMPOSER_HOME"] = os.path.join(user_home, ".composer")
            if os.geteuid() == 0:
                run_kwargs["user"] = pw.pw_uid
                run_kwargs["group"] = pw.pw_gid
        except KeyError:
            pass

    if repo.get('auth_type') == 'ssh':
        key_path = repo.get('deploy_key_path')
        if not key_path or not os.path.exists(key_path):
            key_path, pub_key = generate_deploy_key(repo.get('repo_id', 'default'), owner=owner_user)
            if key_path:
                repo['deploy_key_path'] = key_path
                repo['public_key'] = pub_key
                save_cicd_repo(repo)
        elif os.geteuid() == 0 and owner_user and owner_user != 'root':
            try:
                pw = pwd.getpwnam(owner_user)
                os.chown(key_path, pw.pw_uid, pw.pw_gid)
                os.chmod(key_path, 0o600)
            except (KeyError, OSError):
                pass
        if key_path and os.path.exists(key_path):
            env['GIT_SSH_COMMAND'] = (
                f"ssh -i {key_path} -o IdentitiesOnly=yes "
                f"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
            )

    return env, run_kwargs


def get_git_environment(repo):
    """Builds the execution environment for Git commands including SSH keys."""
    owner = repo.get('owner') or infer_owner_from_target_dir(repo.get('target_dir', ''))
    env, _ = _get_exec_context(repo, owner_user=owner)
    return env


def get_deploy_logs(repo_id, max_lines=200):
    """Fetches the latest deployment log lines for a repository."""
    _ensure_directories()
    log_file = os.path.join(LOGS_DIR, f"deploy_{repo_id}.log")
    if not os.path.exists(log_file):
        return "No deployment logs recorded yet."
    try:
        with open(log_file, 'r', errors='ignore') as f:
            lines = f.readlines()
            return "".join(lines[-max_lines:])
    except Exception as e:
        return f"Error reading logs: {str(e)}"


def _append_log(log_file, message):
    """Appends a line or chunk to the deployment log file."""
    try:
        with open(log_file, 'a') as f:
            f.write((message or '') + "\n")
    except Exception:
        pass


def _run_git_cmd(args, env=None, cwd=None, run_kwargs=None):
    """Executes a git command with safe.directory configured to avoid dubious ownership errors."""
    cmd = ['git', '-c', 'safe.directory=*'] + args
    kw = dict(run_kwargs or {})
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env, **kw)


def detect_target_owner(target_dir):
    """
    Detects the appropriate Linux user and group for target_dir:
    1. Explicit `/home/<user>` home path owner.
    2. Matching Pure-FTPd user directory in `ftp_mgr`.
    3. Non-root owner of target_dir or nearest existing ancestor.
    4. Fallback to `www-data:www-data`.
    """
    abs_target = os.path.abspath(target_dir)

    home_owner = infer_owner_from_target_dir(abs_target)
    if home_owner:
        try:
            user_info = pwd.getpwnam(home_owner)
            group_name = grp.getgrgid(user_info.pw_gid).gr_name
            return home_owner, group_name
        except KeyError:
            pass

    try:
        from ftp_mgr import get_ftp_users
        ftp_users = get_ftp_users()
        sorted_users = sorted(ftp_users, key=lambda x: len(x.get('directory', '')), reverse=True)
        for u in sorted_users:
            u_dir = os.path.abspath(u.get('directory', ''))
            if u_dir and (abs_target == u_dir or abs_target.startswith(u_dir.rstrip('/') + '/')):
                username = u.get('username')
                try:
                    user_info = pwd.getpwnam(username)
                    group_name = grp.getgrgid(user_info.pw_gid).gr_name
                    return username, group_name
                except KeyError:
                    pass
    except Exception:
        pass

    curr = abs_target
    while curr and curr != '/' and not os.path.exists(curr):
        curr = os.path.dirname(curr)

    if os.path.exists(curr):
        try:
            st = os.stat(curr)
            if st.st_uid != 0:
                user = pwd.getpwuid(st.st_uid).pw_name
                group = grp.getgrgid(st.st_gid).gr_name
                return user, group
        except Exception:
            pass

    return 'www-data', 'www-data'


def fix_target_permissions(target_dir, log_file=None):
    """
    Aligns file ownership and permissions for `target_dir`:
    - Shared `/home/<user>` paths: `<user>:<user>` (`0755` dirs, `0644` files preserving executables).
    - `/var/www` paths: `<owner>:www-data` or `www-data:www-data` with SetGID `770/660`.
    """
    if os.geteuid() != 0:
        return

    user, group = detect_target_owner(target_dir)
    is_home_path = bool(infer_owner_from_target_dir(target_dir))
    if log_file:
        _append_log(log_file, f"Syncing file ownership & permissions ({user}:{group})...")

    try:
        subprocess.run(['chown', '-R', f'{user}:{group}', target_dir], check=True, capture_output=True)
        if is_home_path:
            # Keep user home directories accessible (u=rwX,g=rX,o=rX or group read for Apache/Nginx)
            subprocess.run(['chmod', '-R', 'u+rwX,go+rX,go-w', target_dir], check=True, capture_output=True)
        else:
            subprocess.run(['chmod', '-R', 'u+rwX,g+rwX,o-rwx', target_dir], check=True, capture_output=True)
            subprocess.run(['find', target_dir, '-type', 'd', '-exec', 'chmod', 'g+s', '{}', '+'], check=True, capture_output=True)
    except Exception as e:
        if log_file:
            _append_log(log_file, f"Warning syncing permissions: {e}")


def _reload_nextjs_service(pm2_name, target_dir, owner_user, env, log_file):
    """Reloads an isolated systemd Next.js unit when present, otherwise reloads via PM2."""
    # Check isolated systemd unit first (e.g. lite-nextjs-<domain>.service)
    try:
        import isolation_mgr
        from hosting_mgr import get_nextjs_port
        unit_name = isolation_mgr.get_user_nextjs_service_name(pm2_name)
        unit_path = os.path.join(isolation_mgr.SYSTEMD_UNIT_DIR, unit_name)
        if os.path.exists(unit_path):
            _append_log(log_file, f"Restarting isolated Next.js service '{unit_name}'...")
            ok, msg = isolation_mgr.manage_user_nextjs_service(pm2_name, 'restart')
            _append_log(log_file, msg)
            if ok:
                return
        elif owner_user and owner_user != 'root' and isolation_mgr.is_user_isolated(owner_user):
            port = get_nextjs_port(pm2_name)
            if port:
                _append_log(log_file, f"Provisioning isolated Next.js service '{unit_name}'...")
                ok, msg = isolation_mgr.provision_user_nextjs_service(owner_user, pm2_name, target_dir, port)
                _append_log(log_file, msg)
                if ok:
                    return
    except Exception as e:
        _append_log(log_file, f"Notice checking isolated Next.js service: {e}")

    pm2_cmd = shutil.which('pm2') or 'pm2'
    _append_log(log_file, f"Reloading PM2 process '{pm2_name}'...")
    res = subprocess.run([pm2_cmd, 'reload', pm2_name], capture_output=True, text=True, env=env)
    if res.returncode != 0:
        res = subprocess.run([pm2_cmd, 'restart', pm2_name], capture_output=True, text=True, env=env)
    _append_log(log_file, res.stdout)
    subprocess.run([pm2_cmd, 'save'], capture_output=True, text=True, env=env)
    _append_log(log_file, "PM2 process reloaded.")


def _reload_php_services(owner_user, log_file):
    """Reloads per-user isolated PHP-FPM units or global PHP-FPM + webservers."""
    reloaded = False
    if owner_user and owner_user != 'root':
        try:
            res = subprocess.run(
                ['systemctl', 'list-units', '--type=service', '--all', '--no-legend', f'lite-php-fpm-*-{owner_user}.service'],
                capture_output=True, text=True
            )
            units = [line.split()[0] for line in (res.stdout or '').splitlines() if line.strip() and '.service' in line.split()[0]]
            for unit in units:
                r = subprocess.run(['systemctl', 'reload-or-restart', unit], capture_output=True, text=True)
                if r.returncode == 0:
                    _append_log(log_file, f"Reloaded isolated PHP-FPM service {unit}.")
                    reloaded = True
        except Exception:
            pass

    if not reloaded:
        _append_log(log_file, "Detecting PHP-FPM service to clear OPCache...")
        res = subprocess.run(
            "systemctl list-units --type=service --all | grep -m1 -oE 'php[0-9.]+-fpm\\.service'",
            shell=True, capture_output=True, text=True
        )
        php_fpm_id = res.stdout.strip().replace('.service', '') or 'php-fpm'
        r = subprocess.run(['systemctl', 'reload', php_fpm_id], capture_output=True, text=True)
        if r.returncode == 0:
            _append_log(log_file, f"Reloaded {php_fpm_id}.")
            reloaded = True
        else:
            r = subprocess.run(['systemctl', 'restart', php_fpm_id], capture_output=True, text=True)
            if r.returncode == 0:
                _append_log(log_file, f"Restarted {php_fpm_id}.")
                reloaded = True

    if not reloaded:
        _append_log(log_file, "Falling back to reloading webserver...")
        subprocess.run(['systemctl', 'reload', 'apache2'], capture_output=True)
        subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True)
        _append_log(log_file, "Reloaded webserver.")


def run_deployment_pipeline(repo_id, triggered_by='manual'):
    """
    Executes the deployment pipeline for a repository:
    1. Git fetch & pull (or clone) running under target owner UID/GID when shared user.
    2. Build & dependencies step (Next.js npm/pnpm/yarn, Docker compose [admin], Composer).
    3. Service reload (isolated systemd Next.js / PHP-FPM, PM2, or global PHP-FPM).
    4. Commit metadata & deployment status update.
    """
    _ensure_directories()
    repos = get_cicd_repos()
    repo = repos.get(repo_id)
    if not repo:
        return False, "Repository not found."

    with GLOBAL_LOCK:
        if repo_id not in DEPLOYMENT_LOCKS:
            DEPLOYMENT_LOCKS[repo_id] = threading.Lock()
        lock = DEPLOYMENT_LOCKS[repo_id]

    if not lock.acquire(blocking=False):
        return False, "A deployment is already in progress for this repository."

    log_file = os.path.join(LOGS_DIR, f"deploy_{repo_id}.log")
    start_time = time.time()

    try:
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        repo['last_status'] = 'building'
        repo['last_trigger'] = triggered_by
        save_cicd_repo(repo)

        with open(log_file, 'w') as f:
            f.write("====================================================\n")
            f.write(f"Deployment Started: {repo.get('name', repo_id)}\n")
            f.write(f"Trigger: {triggered_by} | Branch: {repo.get('branch', 'main')}\n")
            f.write(f"Started At: {now_str}\n")
            f.write("====================================================\n\n")

        target_dir = os.path.abspath(repo.get('target_dir'))
        repo_url = repo.get('repo_url', '')
        branch = repo.get('branch', 'main')
        auth_type = repo.get('auth_type', 'public')
        app_type = repo.get('app_type', 'domain')
        owner_user = repo.get('owner') or infer_owner_from_target_dir(target_dir)

        if owner_user and owner_user != 'root' and app_type == 'docker':
            raise Exception("Docker Compose deployments require administrator privileges.")
        if owner_user and owner_user != 'root' and not is_path_allowed_for_user(owner_user, target_dir):
            raise Exception(f"Target directory '{target_dir}' is outside /home/{owner_user}/public_html.")

        os.makedirs(target_dir, exist_ok=True)
        if os.geteuid() == 0 and owner_user and owner_user != 'root':
            try:
                pw = pwd.getpwnam(owner_user)
                if os.stat(target_dir).st_uid == 0:
                    os.chown(target_dir, pw.pw_uid, pw.pw_gid)
            except (KeyError, OSError):
                pass

        env, run_kwargs = _get_exec_context(repo, owner_user=owner_user)

        effective_url = repo_url
        if auth_type == 'token' and repo.get('auth_token') and repo_url.startswith('https://'):
            token = repo.get('auth_token').strip()
            effective_url = re.sub(r'^https://', f'https://x-access-token:{token}@', repo_url)
        elif auth_type == 'ssh' and repo_url.startswith('https://'):
            m = re.match(r'^https?://([^/]+)/(.+?)(?:\.git)?$', repo_url)
            if m:
                host, path = m.group(1), m.group(2)
                effective_url = f"git@{host}:{path}.git"

        # --- STEP 1: Git Clone or Pull ---
        _append_log(log_file, "--- [1/3] Updating Git Source Code ---")
        try:
            check = _run_git_cmd(['config', '--global', '--get-all', 'safe.directory'], env=env, run_kwargs=run_kwargs)
            existing_safe = [line.strip() for line in (check.stdout or '').splitlines() if line.strip()]
            if '*' not in existing_safe:
                _run_git_cmd(['config', '--global', '--add', 'safe.directory', '*'], env=env, run_kwargs=run_kwargs)
            if target_dir not in existing_safe:
                _run_git_cmd(['config', '--global', '--add', 'safe.directory', target_dir], env=env, run_kwargs=run_kwargs)
            if os.geteuid() == 0 and not run_kwargs:
                _run_git_cmd(['config', '--system', '--add', 'safe.directory', '*'], env=env)
        except Exception:
            pass

        git_dir = os.path.join(target_dir, '.git')
        if not os.path.exists(git_dir):
            dir_contents = [f for f in os.listdir(target_dir) if f not in ['.git', '.keep', 'index.html', 'default.html']]
            if len(dir_contents) == 0:
                _append_log(log_file, f"Target directory is empty. Cloning {repo_url} (branch: {branch})...")
                res = _run_git_cmd(['clone', '--branch', branch, effective_url, target_dir], env=env, run_kwargs=run_kwargs)
                _append_log(log_file, res.stdout)
                if res.returncode != 0:
                    _append_log(log_file, f"Git clone failed: {res.stderr}")
                    raise Exception(f"Git clone error: {res.stderr.strip()}")
            else:
                _append_log(log_file, "Directory contains existing files. Initializing Git repository...")
                _run_git_cmd(['init', target_dir], env=env, run_kwargs=run_kwargs)
                _run_git_cmd(['-C', target_dir, 'remote', 'remove', 'origin'], env=env, run_kwargs=run_kwargs)
                _run_git_cmd(['-C', target_dir, 'remote', 'add', 'origin', effective_url], env=env, run_kwargs=run_kwargs)
                res = _run_git_cmd(['-C', target_dir, 'fetch', 'origin', branch], env=env, run_kwargs=run_kwargs)
                _append_log(log_file, res.stdout)
                if res.returncode != 0:
                    _append_log(log_file, f"Git fetch failed: {res.stderr}")
                    raise Exception(f"Git fetch error: {res.stderr.strip()}")
                res = _run_git_cmd(['-C', target_dir, 'checkout', '-B', branch, f'origin/{branch}', '-f'], env=env, run_kwargs=run_kwargs)
                _append_log(log_file, res.stdout)
        else:
            _append_log(log_file, f"Fetching latest commits on branch '{branch}'...")
            remotes = (_run_git_cmd(['-C', target_dir, 'remote'], env=env, run_kwargs=run_kwargs).stdout or '').split()
            if 'origin' in remotes:
                _run_git_cmd(['-C', target_dir, 'remote', 'set-url', 'origin', effective_url], env=env, run_kwargs=run_kwargs)
            else:
                _run_git_cmd(['-C', target_dir, 'remote', 'add', 'origin', effective_url], env=env, run_kwargs=run_kwargs)

            res = _run_git_cmd(['-C', target_dir, 'fetch', 'origin', branch], env=env, run_kwargs=run_kwargs)
            _append_log(log_file, res.stdout)
            if res.returncode != 0:
                _append_log(log_file, f"Git fetch error: {res.stderr}")
                err_lower = (res.stderr or '').lower()
                if any(k in err_lower for k in ('could not read', 'not found', 'access rights', 'terminal prompts')):
                    _append_log(log_file, "Hint: For private repositories, configure an SSH Deploy Key or Personal Access Token in Setup.")
                raise Exception(f"Git fetch error: {res.stderr.strip()}")

            _append_log(log_file, f"Synchronizing working tree with 'origin/{branch}'...")
            res = _run_git_cmd(['-C', target_dir, 'checkout', '-f', '-B', branch, f'origin/{branch}'], env=env, run_kwargs=run_kwargs)
            _append_log(log_file, res.stdout)
            res = _run_git_cmd(['-C', target_dir, 'reset', '--hard', f'origin/{branch}'], env=env, run_kwargs=run_kwargs)
            _append_log(log_file, res.stdout)
            if res.returncode != 0:
                _append_log(log_file, f"Git reset error: {res.stderr}")
                raise Exception(f"Git reset error: {res.stderr.strip()}")

        _append_log(log_file, "Git pull completed successfully.\n")
        fix_target_permissions(target_dir, log_file=log_file)

        # --- STEP 2: Build & Dependencies ---
        _append_log(log_file, f"--- [2/3] Running Build & Dependencies ({app_type.upper()}) ---")

        if app_type == 'nextjs':
            pkg_json = os.path.join(target_dir, 'package.json')
            if os.path.exists(pkg_json):
                pkg_mgr = 'npm'
                if os.path.exists(os.path.join(target_dir, 'pnpm-lock.yaml')):
                    pkg_mgr = 'pnpm'
                elif os.path.exists(os.path.join(target_dir, 'yarn.lock')):
                    pkg_mgr = 'yarn'

                custom_build = (repo.get('build_cmd') or '').strip()
                if pkg_mgr == 'npm' and not custom_build:
                    from process_mgr import run_npm_command
                    _append_log(log_file, "Installing dependencies via process_mgr (npm)...")
                    ok_inst, inst_msg = run_npm_command(target_dir, 'install', username=owner_user)
                    _append_log(log_file, inst_msg)
                    if not ok_inst:
                        raise Exception(inst_msg)

                    _append_log(log_file, "Running Next.js production build (npm run build)...")
                    ok_bld, bld_msg = run_npm_command(target_dir, 'run build', username=owner_user)
                    _append_log(log_file, bld_msg)
                    if not ok_bld:
                        raise Exception(bld_msg)
                else:
                    _append_log(log_file, f"Installing dependencies using {pkg_mgr}...")
                    res = subprocess.run([pkg_mgr, 'install'], cwd=target_dir, capture_output=True, text=True, env=env, **run_kwargs)
                    _append_log(log_file, res.stdout)
                    if res.returncode != 0:
                        _append_log(log_file, f"{pkg_mgr} install warning/error: {res.stderr}")

                    build_cmd = custom_build.split() if custom_build else [pkg_mgr, 'run', 'build']
                    _append_log(log_file, f"Running build command: {' '.join(build_cmd)}...")
                    res = subprocess.run(build_cmd, cwd=target_dir, capture_output=True, text=True, env=env, **run_kwargs)
                    _append_log(log_file, res.stdout)
                    if res.returncode != 0:
                        _append_log(log_file, f"Build error: {res.stderr}")
                        raise Exception(f"Build failed: {res.stderr.strip() or res.stdout.strip()}")
            else:
                _append_log(log_file, "Notice: No package.json found in target directory, skipping build.")

        elif app_type == 'docker':
            yml_path = os.path.join(target_dir, 'docker-compose.yml')
            yaml_path = os.path.join(target_dir, 'docker-compose.yaml')
            if os.path.exists(yml_path) or os.path.exists(yaml_path):
                docker_bin = shutil.which('docker')
                if not docker_bin:
                    raise Exception("Docker is not installed on this server.")
                compose_cmd = None
                test_v2 = subprocess.run([docker_bin, 'compose', 'version'], capture_output=True, text=True, env=env)
                if test_v2.returncode == 0:
                    compose_cmd = [docker_bin, 'compose']
                elif shutil.which('docker-compose'):
                    compose_cmd = [shutil.which('docker-compose')]
                if not compose_cmd:
                    raise Exception("Docker Compose not found on this server.")

                build_run_cmd = compose_cmd + ['up', '-d', '--build']
                _append_log(log_file, f"Running '{' '.join(build_run_cmd)}' in {target_dir}...")
                res = subprocess.run(build_run_cmd, cwd=target_dir, capture_output=True, text=True, env=env)
                _append_log(log_file, res.stdout)
                if res.stderr:
                    _append_log(log_file, res.stderr)
                if res.returncode != 0:
                    raise Exception(f"Docker compose failed: {res.stderr.strip() or res.stdout.strip()}")
                subprocess.run([docker_bin, 'image', 'prune', '-f'], capture_output=True, text=True, env=env)
            else:
                _append_log(log_file, "Notice: No docker-compose.yml found in document root.")

        elif app_type in ['domain', 'php']:
            composer_json = os.path.join(target_dir, 'composer.json')
            if os.path.exists(composer_json) and shutil.which('composer'):
                _append_log(log_file, "Found composer.json. Running 'composer install --no-dev --optimize-autoloader'...")
                res = subprocess.run(
                    ['composer', 'install', '--no-dev', '--optimize-autoloader', '--no-interaction'],
                    cwd=target_dir, capture_output=True, text=True, env=env, **run_kwargs
                )
                _append_log(log_file, res.stdout)
                if res.returncode != 0:
                    _append_log(log_file, f"Composer warning: {res.stderr}")

        post_deploy = (repo.get('post_deploy_cmd') or '').strip()
        if post_deploy:
            _append_log(log_file, f"Executing custom post-deploy command: {post_deploy}...")
            res = subprocess.run(post_deploy, shell=True, cwd=target_dir, capture_output=True, text=True, env=env, **run_kwargs)
            _append_log(log_file, res.stdout)
            if res.returncode != 0:
                _append_log(log_file, f"Post-deploy warning: {res.stderr}")

        fix_target_permissions(target_dir, log_file=log_file)
        _append_log(log_file, "Build step completed.\n")

        # --- STEP 3: Service Reload ---
        _append_log(log_file, "--- [3/3] Reloading Application Services ---")
        if app_type == 'nextjs':
            pm2_name = repo.get('pm2_name') or repo.get('name')
            _reload_nextjs_service(pm2_name, target_dir, owner_user, env, log_file)
        elif app_type in ['domain', 'php']:
            _reload_php_services(owner_user, log_file)

        # --- STEP 4: Latest Commit Metadata ---
        commit_info = {}
        try:
            res = _run_git_cmd(
                ['-C', target_dir, 'log', '-1', '--format=%h|%an|%ad|%s', '--date=short'],
                env=env, run_kwargs=run_kwargs
            )
            if res.returncode == 0 and res.stdout.strip():
                parts = res.stdout.strip().split('|')
                commit_info = {
                    'hash': parts[0] if len(parts) > 0 else '',
                    'author': parts[1] if len(parts) > 1 else '',
                    'date': parts[2] if len(parts) > 2 else '',
                    'message': parts[3] if len(parts) > 3 else '',
                }
        except Exception:
            pass

        duration = round(time.time() - start_time, 2)
        _append_log(log_file, "\n====================================================")
        _append_log(log_file, f"Deployment Succeeded in {duration} seconds!")
        _append_log(log_file, f"Commit: {commit_info.get('hash', 'unknown')} - {commit_info.get('message', '')}")
        _append_log(log_file, f"Completed At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        _append_log(log_file, "====================================================\n")

        repo['last_status'] = 'success'
        repo['last_deployed_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        repo['last_duration'] = f"{duration}s"
        if commit_info:
            repo['last_commit'] = commit_info
        save_cicd_repo(repo)
        return True, f"Deployment completed successfully in {duration}s."

    except Exception as e:
        duration = round(time.time() - start_time, 2)
        err_msg = str(e)
        _append_log(log_file, f"\nDeployment Failed: {err_msg}")
        _append_log(log_file, f"Duration: {duration} seconds")
        _append_log(log_file, f"Failed At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        _append_log(log_file, "====================================================\n")

        repo['last_status'] = 'failed'
        repo['last_deployed_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        repo['last_duration'] = f"{duration}s"
        save_cicd_repo(repo)
        return False, f"Deployment failed: {err_msg}"

    finally:
        lock.release()


def verify_webhook_signature(repo, request):
    """Validates GitHub/GitLab webhook signatures and headers. Returns (is_valid, reason)."""
    secret = (repo.get('webhook_secret') or '').strip()
    if not secret:
        return True, "No secret required"

    raw_data = request.get_data()

    gh_sig256 = request.headers.get('X-Hub-Signature-256', '').strip()
    if gh_sig256:
        provided = gh_sig256.split('sha256=')[-1].strip().lower()
        expected = hmac.new(secret.encode('utf-8'), raw_data, hashlib.sha256).hexdigest().lower()
        if hmac.compare_digest(expected, provided):
            return True, "Valid GitHub SHA-256 signature"
        return False, "GitHub signature mismatch"

    gh_sig1 = request.headers.get('X-Hub-Signature', '').strip()
    if gh_sig1:
        provided = gh_sig1.split('sha1=')[-1].strip().lower()
        expected = hmac.new(secret.encode('utf-8'), raw_data, hashlib.sha1).hexdigest().lower()
        if hmac.compare_digest(expected, provided):
            return True, "Valid GitHub SHA-1 signature"
        return False, "GitHub signature mismatch"

    gl_token = request.headers.get('X-Gitlab-Token', '').strip()
    if gl_token:
        if hmac.compare_digest(secret, gl_token):
            return True, "Valid GitLab token"
        return False, "GitLab token mismatch"

    query_secret = request.args.get('secret', '').strip()
    if query_secret and hmac.compare_digest(secret, query_secret):
        return True, "Valid query secret"

    return False, "Missing webhook signature or secret header"


def get_available_targets(role='admin', username=None):
    """
    Discovers existing Next.js apps, Docker apps (admin), and Domains accessible to the user
    with their exact shared-hosting doc_root/path.
    """
    targets = []
    seen = set()

    try:
        from nextjs_mgr import get_nextjs_apps
        for app in get_nextjs_apps(role=role, username=username):
            d = app.get('domain')
            if d and f"nextjs_{d}" not in seen:
                targets.append({
                    'id': f"nextjs_{d}",
                    'name': f"{d} (Next.js App)",
                    'domain': d,
                    'app_type': 'nextjs',
                    'default_dir': app.get('path') or f"/var/www/{d}",
                    'pm2_name': d,
                    'owner': app.get('owner'),
                })
                seen.add(f"nextjs_{d}")
    except Exception:
        pass

    if role == 'admin':
        try:
            from docker_mgr import get_docker_apps
            for app in get_docker_apps(role='admin'):
                d = app.get('domain')
                if d and f"docker_{d}" not in seen:
                    targets.append({
                        'id': f"docker_{d}",
                        'name': f"{d} (Docker App)",
                        'domain': d,
                        'app_type': 'docker',
                        'default_dir': app.get('path') or f"/var/www/{d}",
                        'pm2_name': '',
                        'owner': app.get('owner'),
                    })
                    seen.add(f"docker_{d}")
        except Exception:
            pass

    try:
        from domains_mgr import get_virtual_hosts
        for vh in get_virtual_hosts(role=role, username=username):
            d = vh.get('domain')
            if d and f"domain_{d}" not in seen:
                owner = vh.get('owner')
                fallback_dir = f"/home/{owner}/public_html/{d}" if owner else f"/var/www/{d}"
                if owner and vh.get('is_main_domain'):
                    fallback_dir = f"/home/{owner}/public_html"
                targets.append({
                    'id': f"domain_{d}",
                    'name': f"{d} (PHP / Static Web)",
                    'domain': d,
                    'app_type': 'domain',
                    'default_dir': vh.get('doc_root') or fallback_dir,
                    'pm2_name': '',
                    'owner': owner,
                })
                seen.add(f"domain_{d}")
    except Exception:
        pass

    return targets

