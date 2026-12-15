import subprocess
import json
import os
import shutil

PM2_BIN = "/usr/bin/pm2"
PM2_HOME = "/root/.pm2"

def is_pm2_installed():
    """Checks if PM2 is available in the system path."""
    return os.path.exists(PM2_BIN) or shutil.which('pm2') is not None

def get_pm2_cmd():
    return PM2_BIN if os.path.exists(PM2_BIN) else 'pm2'

def list_processes():
    """Returns a list of running PM2 processes in JSON format."""
    if not is_pm2_installed():
        return []
    
    try:
        env = os.environ.copy()
        env["PM2_HOME"] = PM2_HOME
        result = subprocess.run([get_pm2_cmd(), 'jlist'], capture_output=True, text=True, check=True, env=env)
        return json.loads(result.stdout)
    except Exception:
        return []

def manage_process(action, name_or_id):
    """
    Performs an action (start, stop, restart, delete) on a PM2 process.
    """
    if action not in ['start', 'stop', 'restart', 'delete']:
        return False, "Invalid action."
    
    try:
        env = os.environ.copy()
        env["PM2_HOME"] = PM2_HOME
        subprocess.run([get_pm2_cmd(), action, str(name_or_id)], check=True, capture_output=True, text=True, env=env)
        return True, f"Process {action}ed successfully."
    except subprocess.CalledProcessError as e:
        return False, f"Error: {e.stderr.strip()}"

def start_nextjs_app(app_path, app_name, port):
    """
    Starts a Next.js application using PM2.
    """
    if not os.path.exists(app_path):
        return False, f"Path does not exist: {app_path}"
    
    try:
        env = os.environ.copy()
        env["PM2_HOME"] = PM2_HOME
        
        # Check for ecosystem.config.js (Prioritize)
        ecosystem_path = os.path.join(app_path, 'ecosystem.config.js')
        if os.path.exists(ecosystem_path):
            cmd = [get_pm2_cmd(), 'start', 'ecosystem.config.js', '--name', app_name]
        else:
            # Check if it's a standard next.js app (has package.json)
            pkg_json = os.path.join(app_path, 'package.json')
            if not os.path.exists(pkg_json):
                return False, "No package.json or ecosystem.config.js found in the specified path."
            
            # Command to start: npm start -- -p PORT
            if not port:
                return False, "Port is required when no ecosystem.config.js is found."
            
            cmd = [
                get_pm2_cmd(), 'start', 'npm', 
                '--name', app_name, 
                '--', 'start', '--', '-p', str(port)
            ]
        
        subprocess.run(cmd, cwd=app_path, check=True, capture_output=True, text=True, env=env)
        # Save to ensure it persists across reboots
        subprocess.run([get_pm2_cmd(), 'save'], check=True, env=env)
        
        return True, f"Application '{app_name}' started successfully."
    except subprocess.CalledProcessError as e:
        return False, f"Failed to start app: {e.stderr.strip()}"

def ensure_node_bin_executable(app_path):
    """Ensure local node_modules/.bin entries have execute permissions without escaping node_modules."""
    nm_root = os.path.realpath(os.path.join(app_path, "node_modules"))
    bin_dir = os.path.join(nm_root, ".bin")
    if not os.path.isdir(bin_dir):
        return 0

    fixed = 0
    try:
        for entry in os.listdir(bin_dir):
            candidate = os.path.join(bin_dir, entry)
            target = os.path.realpath(candidate)
            if os.path.commonpath([nm_root, target]) != nm_root:
                continue
            if os.path.isfile(target):
                mode = os.stat(target).st_mode
                if (mode & 0o111) == 0:
                    os.chmod(target, mode | 0o755)
                    fixed += 1
    except OSError:
        pass
    return fixed


def _package_declares_next(pkg_json_path):
    """Return True if package.json lists 'next' in dependencies or devDependencies."""
    try:
        with open(pkg_json_path, "r") as f:
            pkg = json.load(f)
        deps = pkg.get("dependencies") or {}
        dev_deps = pkg.get("devDependencies") or {}
        scripts = pkg.get("scripts") or {}
        build_script = str(scripts.get("build") or "")
        return ("next" in deps) or ("next" in dev_deps) or ("next " in build_script) or (build_script.strip() == "next")
    except Exception:
        return False


def _clean_npm_output(raw_text):
    """Strip noisy npm upgrade notice lines from command output."""
    if not raw_text:
        return ""
    lines = [
        line for line in raw_text.splitlines()
        if line.strip() and not line.lstrip().startswith("npm notice")
    ]
    return "\n".join(lines).strip()


def _repair_root_owned_build_dirs(app_path, username, uid, gid):
    """Reclaim root-owned node_modules/.next/npm-cache inside a user's home if needed."""
    if os.geteuid() != 0 or not username:
        return
    home_root = os.path.realpath(f"/home/{username}")
    real_app = os.path.realpath(app_path)
    if os.path.commonpath([home_root, real_app]) != home_root:
        return

    for subdir in ("node_modules", ".next"):
        target = os.path.join(real_app, subdir)
        if os.path.exists(target) and not os.path.islink(target):
            try:
                if os.stat(target).st_uid == 0:
                    subprocess.run(["chown", "-hR", f"{uid}:{gid}", target], capture_output=True, check=False)
            except OSError:
                pass


def run_npm_command(app_path, command, username=None):
    """
    Runs an npm command (install or build) in the specified directory.
    Drops privileges to `username` when provided so untrusted npm scripts never run as root.
    """
    if command not in ['install', 'run build']:
        return False, "Invalid npm command."
    
    if not os.path.exists(app_path):
        return False, f"Path does not exist: {app_path}"

    pkg_json_path = os.path.join(app_path, "package.json")
    if not os.path.isfile(pkg_json_path):
        return False, f"No package.json found in {app_path}. Upload your app files (including package.json) to {app_path} first."
    
    try:
        env = os.environ.copy()
        run_kwargs = {}
        npm_bin = 'npm'
        env['NPM_CONFIG_UPDATE_NOTIFIER'] = 'false'
        env['NPM_CONFIG_FUND'] = 'false'
        env['NPM_CONFIG_AUDIT'] = 'false'

        if username:
            import pwd
            import isolation_mgr
            ok_node, node_bin = isolation_mgr.ensure_system_node_runtime()
            if ok_node and node_bin:
                node_dir = os.path.dirname(node_bin)
                env['PATH'] = f"{node_dir}:/usr/local/bin:/usr/bin:/bin"
                candidate_npm = os.path.join(node_dir, 'npm')
                if os.path.exists(candidate_npm):
                    npm_bin = candidate_npm
            pw = pwd.getpwnam(username)
            user_home = f"/home/{username}"
            npm_cache = os.path.join(user_home, ".npm")
            env['HOME'] = user_home
            env['NPM_CONFIG_CACHE'] = npm_cache
            if os.geteuid() == 0:
                os.makedirs(npm_cache, exist_ok=True)
                try:
                    if os.stat(npm_cache).st_uid != pw.pw_uid:
                        os.chown(npm_cache, pw.pw_uid, pw.pw_gid)
                except OSError:
                    pass
                _repair_root_owned_build_dirs(app_path, username, pw.pw_uid, pw.pw_gid)
                run_kwargs['user'] = pw.pw_uid
                run_kwargs['group'] = pw.pw_gid

        # Always repair missing +x on uploaded/chmodded node_modules/.bin scripts
        ensure_node_bin_executable(app_path)

        local_bin = os.path.join(app_path, "node_modules", ".bin")
        env['PATH'] = f"{local_bin}:{env.get('PATH', '/usr/local/bin:/usr/bin:/bin')}"

        auto_installed = False
        if command == 'run build':
            nm_dir = os.path.join(app_path, "node_modules")
            next_bin = os.path.join(local_bin, "next")
            needs_install = (not os.path.isdir(nm_dir)) or (
                _package_declares_next(pkg_json_path) and not os.path.exists(next_bin)
            )
            if needs_install:
                install_env = env.copy()
                install_env.pop("NODE_ENV", None)
                install_cmd = [npm_bin, "install", "--include=dev"]
                subprocess.run(
                    install_cmd,
                    cwd=app_path,
                    capture_output=True,
                    text=True,
                    check=True,
                    env=install_env,
                    **run_kwargs,
                )
                ensure_node_bin_executable(app_path)
                auto_installed = True

        cmd_env = env.copy()
        if command == 'install':
            cmd_env.pop("NODE_ENV", None)
            cmd = [npm_bin, "install", "--include=dev"]
        else:
            cmd = [npm_bin] + command.split()

        subprocess.run(cmd, cwd=app_path, capture_output=True, text=True, check=True, env=cmd_env, **run_kwargs)
        ensure_node_bin_executable(app_path)
        if auto_installed:
            return True, "Dependencies installed automatically and npm run build completed successfully."
        return True, f"npm {command} completed successfully."
    except subprocess.CalledProcessError as e:
        details = _clean_npm_output(e.stderr) or _clean_npm_output(e.stdout) or e.stderr.strip() or e.stdout.strip()
        return False, f"npm {command} failed: {details}"
    except Exception as e:
        return False, f"An error occurred: {str(e)}"

def get_process_logs(name, lines=100):
    """Fetches the latest logs for a specific process."""
    try:
        # pm2 logs --lines N --nostream name
        result = subprocess.run(['pm2', 'logs', name, '--lines', str(lines), '--nostream'], 
                                capture_output=True, text=True, check=True)
        return result.stdout
    except Exception as e:
        return f"Error fetching logs: {str(e)}"
