# User Account & Process Isolation Implementation Study for Lite-cPanel (CageFS / CWP Secure Kernel Equivalent)

This document captures a full codebase audit and a complete, production-ready implementation blueprint for multi-tenant user, filesystem, process, and kernel isolation on **Ubuntu 24.04 (Noble)** for **Lite-cPanel**.

> **Goal**: Even if a shared hosting user's website, PHP app, Node.js/Next.js app, cron job, or FTP/SSH account is completely compromised (arbitrary RCE inside that user's context), the attacker must **not** be able to:
> 1. Escalate privileges to `root` or `www-data`.
> 2. Read, modify, or delete another tenant's files, SSL certificates, databases, or environment secrets.
> 3. Inspect other users' running processes, command lines, or environment variables.
> 4. Access internal admin panels/services on `127.0.0.1` or hijack other tenants' localhost ports.
> 5. Exhaust host CPU, RAM, disk I/O, or PIDs (fork bombs) to take down the server.

---

## 1. Current Codebase Security & Isolation Audit

The following gaps were identified directly in the current repository and **must be resolved alongside OS/kernel isolation**:

### 1.1 Web / PHP Execution Runs as Shared `www-data`
- **Where**:
  - `cpanel/app/php_mgr.py` (`_get_fpm_socket_path` reads `/etc/php/{version}/fpm/pool.d/www.conf`, falling back to `/run/php/php{version}-fpm.sock`).
  - `scripts/web-stack-installer.sh` (`chown -R www-data:www-data "$doc_root"`).
- **Risk**: Every tenant's PHP code runs in the same `www-data` FPM pool. Compromising User A's WordPress/PHP site gives code execution as `www-data`, enabling cross-tenant reads/writes wherever `www-data` or world-readable permissions apply.

### 1.2 Next.js / PM2 Runs as `root` & Unscoped Process Controls
- **Where**:
  - `cpanel/app/cpanel.py` (`os.environ["PM2_HOME"] = "/root/.pm2"`, runs `pm2 resurrect` as `root`).
  - `cpanel/app/process_mgr.py` (`PM2_HOME = "/root/.pm2"`, `start_nextjs_app`, `run_npm_command`, `list_processes`, `manage_process`, `get_process_logs` all run as `root`).
  - `cpanel/app/lib/routes_nextjs.py` (`process_manager` lists all PM2 processes without filtering by `role`/`username`, and `manage_process` / `api_process_logs` do not verify domain/process ownership).
- **Risk**:
  - **Direct `root` compromise**: Any shared user with Next.js access can put malicious scripts in `package.json` (`scripts.start` / `postinstall`) or `ecosystem.config.js` and get **`root` RCE** via `npm install` / `npm run build` / `pm2 start`.
  - **Cross-tenant tampering**: Shared users can view, stop, restart, delete, or read logs of other tenants' or admin's PM2 processes.

### 1.3 Web Terminal Exposes `root` Shell to Non-Admin Users
- **Where**:
  - `cpanel/app/lib/routes_system.py` (`@system_bp.route('/terminal')` has `@login_required`, missing `@admin_required`).
  - `cpanel/app/terminal_mgr.py` (`terminal_ws` on `/terminal/ws` only checks `session.get('logged_in')`, sets `os.environ["HOME"] = "/root"`, and executes `/bin/bash -l` as `root`).
- **Risk**: Any authenticated shared user can connect directly to `/terminal/ws` and obtain an interactive `root` bash shell.

### 1.4 Docker Access for Shared Users Is Root-Equivalent
- **Where**:
  - `cpanel/app/lib/routes_docker.py` (`docker_route` allows `role == 'user'` to invoke `run_container`, `manage_container`, and `run_docker_compose`).
  - `cpanel/app/docker_mgr.py` (`run_container`, `manage_container`, `run_docker_compose` run directly against the root host Docker daemon).
- **Risk**: Any user able to run `docker compose up -d --build` from their `docker-compose.yml` (or launch containers) can bind-mount `/` or use `--privileged` to obtain full `root` on the host.

### 1.5 File Manager Privilege & Prefix/Symlink Hazards
- **Where**:
  - `cpanel/app/filemanager_mgr.py` (`_safe_path` uses `path.startswith(root)`, `FORBIDDEN = ['/proc', '/sys', '/dev', '/run', '/boot']`, and all file I/O runs in the `root` Flask process).
- **Risk**:
  - Prefix collision: if `username` is `ali` and another user is `alice`, `"/home/alice".startswith("/home/ali")` is `True`. Must use `os.path.commonpath([path, root]) == root`.
  - Symlink / archive slip risks when root writes or reads inside user-owned directories (`save_upload`, `decompress_entry`, `write_file`, `read_file`). Operations for shared users should either drop EUID/EGID to the target user or enforce `O_NOFOLLOW` / symlink-free path checks + ownership enforcement.

### 1.6 World-Readable Home / Web Directories & Unisolated `/proc`
- **Where**:
  - `cpanel/app/hosting_mgr.py` (`add_user` sets `chmod 711 /home/{username}` and `chmod 755 /home/{username}/public_html`).
  - `cpanel/app/domains_mgr.py`, `cpanel/app/nextjs_mgr.py`, `cpanel/app/docker_mgr.py` (`chown -R {username}:{username} {doc_root}`).
- **Risk**: `0755` makes user files world-readable to any local UID (via cron, SSH, compromised PHP/Node once moved off `www-data`, etc.). Also `/proc` exposes all PIDs, command lines, and environment metadata across users.

### 1.7 Database & Localhost Port Exposure
- **Where**:
  - `cpanel/app/database_mgr.py`, `cpanel/app/mongodb_mgr.py`, `cpanel/app/nextjs_mgr.py`, `cpanel/app/docker_mgr.py`.
- **Risk**:
  - Compromised local code on the server can probe `127.0.0.1:2083` (cPanel), `127.0.0.1:8081` (Mongo Express), or other users' allocated localhost ports (`3000+` Next.js, `9000+` Docker).
  - MySQL/MariaDB users must never have `FILE`, `PROCESS`, or `SUPER` privileges and should have `MAX_USER_CONNECTIONS` limits.

---

## 2. Target Architecture: Layered Isolation on Ubuntu 24.04

Because **CloudLinux CageFS** and **CWP Secure Kernel** rely on proprietary RHEL/CentOS kernel modules or custom kernels, Lite-cPanel should implement the **same security guarantees using mainline Linux kernel & Ubuntu 24.04 native primitives**:

| Capability | CloudLinux / CWP Mechanism | Lite-cPanel Ubuntu 24.04 Equivalent |
|---|---|---|
| Per-user web execution | suEXEC / CageFS PHP selector | **Per-user PHP-FPM pools** (`user = {u}`, `group = {u}`) + Unix sockets |
| Per-user Node.js execution | CloudLinux Node.js Selector | **Per-user `systemd` service units** (`User={u}`, `Group={u}`, own `PM2_HOME` or direct Node unit) |
| Virtualized filesystem | CageFS mount points | **`systemd` Mount Namespaces** (`ProtectHome=tmpfs`, `ProtectSystem=strict`, `InaccessiblePaths=`, `PrivateTmp=yes`) + optional **OverlayFS/Bind Chroot Skeleton** for SSH/Cron |
| Process visibility isolation | Secure Kernel / `hidepid` | **`/proc` mounted with `hidepid=2,gid=procview`** + `ProtectProc=invisible` |
| SUID / privilege escalation block | `NoNewPrivileges` / Secure Kernel | **`NoNewPrivileges=yes`** + empty `CapabilityBoundingSet=` + `pam_cap`/no-new-privs wrapper |
| Kernel hardening | grsecurity / sysctl | **`/etc/sysctl.d/99-lite-cpanel-hardening.conf`** (`protected_symlinks`, `ptrace_scope=2`, `unprivileged_bpf_disabled=1`, `apparmor_restrict_unprivileged_userns=1`) |
| Mandatory Access Control | SELinux / CageFS | **AppArmor profiles** for user PHP-FPM & Node.js runtimes |
| CPU / RAM / PID limits | LVE (Lightweight Virtual Environment) | **`cgroups v2`** via `systemd` `user-{uid}.slice` (`CPUQuota=`, `MemoryMax=`, `TasksMax=`, `IOWeight=`) |
| Cross-user local network isolation | CageFS / firewall | **Unix sockets** for PHP-FPM & Next.js + **`nftables` `skuid` rules** blocking `127.0.0.1` admin/peer ports |

---

## 3. Detailed Implementation Design by Component

### Phase 1: Immediate Privilege-Escalation Fixes (Must Do First)
1. **Terminal Lockdown**:
   - In `cpanel/app/lib/routes_system.py`: add `@admin_required` to `/terminal`.
   - In `cpanel/app/terminal_mgr.py`: verify `session.get('role') == 'admin'` inside `terminal_ws(ws)` before `pty.fork()`, closing the socket immediately if not admin.
2. **Docker Lockdown**:
   - In `cpanel/app/lib/routes_docker.py`: either enforce `@admin_required` on host Docker operations (`run`, `start`/`stop`/`restart`/`rm`, `proxy_compose_up`), or implement isolated Rootless Docker per user in a dedicated later phase. Do **not** expose the host root Docker socket to shared users.
3. **File Manager Path & Privilege Safety**:
   - In `cpanel/app/filemanager_mgr.py`:
     - Replace `path.startswith(root)` with `os.path.commonpath([path, root]) == root`.
     - For `role == 'user'`, validate symlink targets before read/write/extract (reject symlinks resolving outside `root`), prevent zip-slip/tar-slip during `decompress_entry`, and set ownership of created/uploaded/extracted files to `{username}:{username}` (or run file-manager worker subprocesses under the target `uid`/`gid` for user accounts).
4. **Apply Kernel Hardening (`sysctl` + `/proc` `hidepid`)**:
   - Create `/etc/sysctl.d/99-lite-cpanel-hardening.conf`:
     ```ini
     fs.protected_symlinks = 1
     fs.protected_hardlinks = 1
     fs.protected_fifos = 2
     fs.protected_regular = 2
     kernel.kptr_restrict = 2
     kernel.dmesg_restrict = 1
     kernel.yama.ptrace_scope = 2
     kernel.unprivileged_bpf_disabled = 1
     kernel.perf_event_paranoid = 3
     kernel.apparmor_restrict_unprivileged_userns = 1
     net.ipv4.conf.all.rp_filter = 1
     net.ipv4.conf.default.rp_filter = 1
     ```
   - Create system group `procview` (add `root`, `systemd-journal`, and any monitoring agent if needed) and configure `/proc` in `/etc/fstab`:
     ```fstab
     proc /proc proc defaults,hidepid=2,gid=procview 0 0
     ```
     Apply live with `mount -o remount,hidepid=2,gid=procview /proc` (skipping cleanly inside unprivileged containers where `/proc` remount is disallowed).

---

### Phase 2: Filesystem & Per-User Process Isolation

#### 2.1 Strict Home & Web Root Permissions
- Update `cpanel/app/hosting_mgr.py`, `domains_mgr.py`, `nextjs_mgr.py`, `wordpress_mgr.py`, and `ftp_mgr.py`:
  - `/home/{username}`: owner `{username}:www-data`, mode `0710` (`drwxr-x---` or `0710` with `setfacl -m u:www-data:x`).
  - `/home/{username}/tmp`: owner `{username}:{username}`, mode `0700` (private PHP/app temp dir).
  - `/home/{username}/public_html` (and addon domain subdirs):
    - Directories: `0750`, owner `{username}:www-data`.
    - Files: `0640`, owner `{username}:www-data`.
    - Set `chmod g+s` on web directories so new files keep `www-data` group readability for Nginx/Apache static serving, while `other` has `0` permissions (`---`).
    - Sensitive app files (`.env`, `wp-config.php`) can even be `0600` `{username}:{username}` because PHP-FPM/Node.js runs **as `{username}`**, not `www-data`!
  - Make sure `www-data` is **never** added to any user's primary group (already enforced on SFTP toggle in `ftp_mgr.py` line 495; keep that invariant).

#### 2.2 Per-User PHP-FPM Pools + Systemd Isolation
Instead of running all sites on `/etc/php/{ver}/fpm/pool.d/www.conf`:
1. **Option A (Pool-per-User inside `php{ver}-fpm`)**:
   - Create `/etc/php/{ver}/fpm/pool.d/user_{username}.conf` whenever a user has domains on PHP `{ver}`:
     ```ini
     [user_{username}]
     user = {username}
     group = {username}
     listen = /run/php/php{ver}-fpm-{username}.sock
     listen.owner = www-data
     listen.group = www-data
     listen.mode = 0660
     pm = ondemand
     pm.max_children = 10
     pm.process_idle_timeout = 30s
     pm.max_requests = 500
     php_admin_value[open_basedir] = /home/{username}:/home/{username}/tmp:/usr/share/php
     php_admin_value[sys_temp_dir] = /home/{username}/tmp
     php_admin_value[upload_tmp_dir] = /home/{username}/tmp
     php_admin_value[session.save_path] = /home/{username}/tmp
     php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl
     ```
2. **Option B (Recommended for True CageFS Isolation — Per-User `php-fpm` Systemd Unit)**:
   - Pool-per-user inside a single `php-fpm` master shares one master mount namespace (`open_basedir` can be bypassed if `exec`/FFI isn't blocked or via native PHP extensions).
   - Running a **`systemd` template unit** `lite-php-fpm@{ver}-{username}.service` (with `Type=simple`, `ExecStart=/usr/sbin/php-fpm{ver} --nodaemonize --fpm-config /etc/lite-cpanel/php-fpm/{ver}/{username}.conf`) lets `systemd` enforce **kernel-level isolation per user**:
     ```ini
     [Service]
     User={username}
     Group={username}
     RuntimeDirectory=lite-php/{username}
     ProtectSystem=strict
     ProtectHome=tmpfs
     BindPaths=/home/{username}
     BindReadOnlyPaths=/etc/ssl/certs /etc/resolv.conf /usr/share/php
     InaccessiblePaths=/root /var/lib/lite-cpanel /etc/shadow /etc/mysql /etc/letsencrypt
     PrivateTmp=yes
     PrivateDevices=yes
     ProtectKernelTunables=yes
     ProtectKernelModules=yes
     ProtectControlGroups=yes
     ProtectProc=invisible
     ProcSubset=pid
     NoNewPrivileges=yes
     CapabilityBoundingSet=
     RestrictSUIDSGID=yes
     LockPersonality=yes
     RestrictRealtime=yes
     SystemCallFilter=@system-service
     SystemCallFilter=~@privileged @resources @mount @reboot @swap @raw-io @debug
     Slice=user-{uid}.slice
     ```
   - Update `php_mgr.py` (`set_domain_php_version`, `_get_fpm_socket_path`) and `domains_mgr.py` so user domain vhosts (both Apache `SetHandler "proxy:unix:..."` and Nginx `fastcgi_pass unix:...`) point to `/run/lite-php/{username}/php{ver}-fpm.sock`.
   - Keep `www.conf` **only** for `admin` (`root`-owned `/var/www/*` sites) and `phpmyadmin`, or migrate admin sites to their own dedicated pool.

#### 2.3 Per-User Next.js / Node.js Execution (Replacing Root PM2)
- Refactor `cpanel/app/process_mgr.py` and `cpanel/app/lib/routes_nextjs.py`:
  - **Stop running user apps in `/root/.pm2`**.
  - Two clean patterns:
    1. **Best isolation**: Generate a `systemd` unit `lite-nextjs@{domain}.service` for each app, running under `User={username}`, `Group={username}`, `WorkingDirectory={app_path}`, with the exact same `ProtectHome=tmpfs`, `BindPaths=/home/{username}`, `InaccessiblePaths=...`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `Slice=user-{uid}.slice` hardening!
    2. **Or per-user PM2 daemon**: Execute `pm2` and `npm` under `su`/`setpriv` or `subprocess.run(..., user=uid, group=gid)` with `PM2_HOME=/home/{username}/.pm2`, managed via a per-user `systemd` service `lite-pm2@{username}.service` with the namespace sandboxing above.
  - Scope `routes_nextjs.py` (`process_manager`, `manage_process`, `api_process_logs`, `run_npm_command`) strictly to domains/apps owned by `session['username']` when `role == 'user'`.
  - **Port / Socket Isolation**:
    - Prefer Unix sockets (`/run/lite-nextjs/{username}/{domain}.sock`) or bind to `127.0.0.1:<allocated_port>` combined with `nftables` owner checks so User A cannot bind to User B's allocated port or connect to it locally.

---

### Phase 3: CageFS-Style Skeleton Jail for Cron, SSH & CLI Tools

`systemd` namespaces isolate PHP-FPM and Next.js cleanly, **but** shared users can also execute commands via **Cron Jobs** (`cron_mgr.py`) and **SSH/SFTP** (`ftp_mgr.py`). To jail those identically:

1. **Shared Read-Only Skeleton (`/var/cagefs-skeleton/`)**:
   - Build a minimal rootfs skeleton containing only approved binaries/libraries (`/bin`, `/usr/bin`, `/lib`, `/lib64`, `/usr/lib`, `/etc/ssl/certs`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/usr/bin/php*`, `/usr/bin/node`, `/usr/bin/npm`, `curl`, `tar`, `unzip`, `git` if allowed).
   - **Do NOT include** `/etc/shadow`, real `/etc/passwd` (other users), `sudo`, `su`, `pkexec`, `mount`, `iptables`, `systemctl`, or compilers (`gcc`) unless explicitly enabled.
   - Generate a per-user `/var/cagefs/{username}/etc/passwd` and `group` containing **only** `root`, `nobody`, `www-data`, and `{username}`.
2. **Per-User Jail Mounts (`/var/cagefs/{username}/`)**:
   - Read-only bind mounts from `/var/cagefs-skeleton/*`.
   - Read-write bind mount `/home/{username}` -> `/var/cagefs/{username}/home/{username}`.
   - Private `tmpfs` at `/var/cagefs/{username}/tmp`.
   - Private `/proc` with `hidepid=2` at `/var/cagefs/{username}/proc`.
3. **Wire Into Cron & SSH**:
   - **Cron (`cron_mgr.py`)**: For `role == 'user'`, either:
     - Run user cron jobs via a jailed wrapper (`/usr/local/sbin/lite-jail-exec {username} /bin/sh -c "..."`) that enters the user's mount namespace / chroot with `PR_SET_NO_NEW_PRIVS` and `user-{uid}.slice` limits, **or**
     - Use `systemd` transient/timer units (`systemd-run`) with the same `ProtectHome=tmpfs` + `NoNewPrivileges=yes` unit template instead of raw `/var/spool/cron`.
   - **SSH (`ftp_mgr.py` / `hosting_mgr.py`)**:
     - Keep `sftp` jailed to `/var/sftp_jails/{username}` (already implemented).
     - If SSH shell access is granted to a user, force `ChrootDirectory /var/cagefs/{username}` via `sshd_config` `Match Group` and ensure `PR_SET_NO_NEW_PRIVS` is enforced via PAM (`pam_cap` / jail wrapper shell).

---

### Phase 4: `cgroups v2` Resource Limits, AppArmor & Network Containment

#### 4.1 Hosting Plan `cgroups v2` Limits (`hosting_mgr.py` + `admin_plans.html`)
Add resource limit columns to the `plans` table in `/var/lib/lite-cpanel/hosting.db`:
- `cpu_quota_percent INTEGER DEFAULT 100` (e.g., `100` = 1 vCPU core, `200` = 2 cores)
- `memory_max_mb INTEGER DEFAULT 1024` (hard RAM cap)
- `tasks_max INTEGER DEFAULT 128` (max processes/threads — stops fork bombs)
- `io_weight INTEGER DEFAULT 100` (disk I/O priority `10`–`10000`)

Apply on user creation (`add_user`), plan update (`update_plan` / `update_user_plan`), and boot:
```bash
systemctl set-property "user-${UID}.slice" \
  CPUAccounting=yes CPUQuota="${CPU_QUOTA}%" \
  MemoryAccounting=yes MemoryMax="${MEMORY_MAX_MB}M" \
  TasksAccounting=yes TasksMax="${TASKS_MAX}" \
  IOAccounting=yes IOWeight="${IO_WEIGHT}"
```
Also persist drop-ins at `/etc/systemd/system/user-${UID}.slice.d/50-lite-cpanel.conf` so limits survive reboots.

#### 4.2 AppArmor Profiles (Ubuntu 24.04 Native)
Create reusable AppArmor profiles in `/etc/apparmor.d/`:
- `lite-cpanel-user-php` and `lite-cpanel-user-node`:
  - Allow read/write/lock only inside `@{HOME}/**` and `@{USER_TMP}/**`.
  - Explicitly `deny` reads/writes to `/etc/shadow`, `/root/**`, `/var/lib/lite-cpanel/**`, `/etc/mysql/**`, `/etc/letsencrypt/**`, and `/home/*/**` outside the user's own directory.
  - Restrict raw sockets (`deny network raw`, `deny network packet`) and `ptrace`.
  - Load profiles with `apparmor_parser -r` and attach via `AppArmorProfile=` in the user's `systemd` unit.

#### 4.3 Localhost & Database Containment
1. **NFTables / IPTables Owner Rules (Anti-SSRF & Local Service Protection)**:
   - Block non-root UIDs (`uid >= 1000` shared hosting users) from connecting over loopback (`lo`) to internal admin/panel/database-UI ports:
     - `2083` (Lite-cPanel web UI)
     - `8081` (Mongo Express)
     - Optionally other users' Next.js/Docker backend ports (only `www-data` and `root` need to proxy to `127.0.0.1:3000+` / `9000+`!).
   - Example `nftables` rule:
     ```nft
     table inet lite_isolation {
         chain output {
             type filter hook output priority 0; policy accept;
             oifname "lo" meta skuid >= 1000 tcp dport { 2083, 8081 } counter reject with tcp reset
             oifname "lo" meta skuid >= 1000 meta skuid != 33 tcp dport 3000-9999 counter drop
         }
     }
     ```
     *(Note: verify each user's own UID/app needs before blocking `3000-9999`, or switch Next.js/Docker upstreams to per-user Unix sockets inside `/run/lite-apps/{username}/` so no user needs TCP loopback access to app ports at all!)*
2. **MySQL / MariaDB & MongoDB Hardening**:
   - In `database_mgr.py`: verify shared users only ever receive privileges on `` `{username}_%`.* `` (never `FILE`, `PROCESS`, `SUPER`, `SHUTDOWN`), and add `WITH MAX_USER_CONNECTIONS 25` (or plan-configurable).
   - Bind MariaDB (`127.0.0.1`) and MongoDB (`127.0.0.1`) to localhost unless remote access is intentionally configured.

---

## 4. Proposed Module & Lifecycle Integration Map

### New Module: `cpanel/app/isolation_mgr.py`
Centralize all isolation primitives cleanly (no duplicate shell logic across managers):
- `apply_kernel_hardening()` — writes `/etc/sysctl.d/99-lite-cpanel-hardening.conf` and applies `sysctl --system`, ensures `procview` group & `/proc` `hidepid=2`.
- `ensure_user_isolation(username, plan_limits)` — creates `/home/{username}/tmp`, applies `0710`/`0750`/`0640` permissions, sets `user-{uid}.slice` `cgroups v2` drop-in, provisions per-user CageFS skeleton/mount if enabled, and ensures AppArmor profiles are loaded.
- `provision_user_php_fpm(username, php_version, plan_limits)` / `remove_user_php_fpm(username, php_version)` — manages per-user `systemd` PHP-FPM units and sockets.
- `provision_user_nextjs_service(username, domain, app_path, port_or_socket)` / `remove_user_nextjs_service(username, domain)` — manages sandboxed per-user `systemd` Next.js services (replacing root PM2).
- `cleanup_user_isolation(username)` — called by `user_cleanup_mgr.py` (`cleanup_user_system_resources`) to stop/disable all `lite-php-fpm@*-{username}`, `lite-nextjs@{domain}`, remove `user-{uid}.slice.d`, unmount `/var/cagefs/{username}`, and remove AppArmor/jail artifacts cleanly before `userdel`.
- `get_isolation_status()` — reports status of kernel sysctls, `/proc hidepid`, AppArmor profiles, `cgroups v2`, and per-user sandboxing in the admin UI (e.g. a new "Security / Isolation" card in Settings or Dedicated Admin page).

### Files Requiring Updates During Implementation
| File | Planned Change |
|---|---|
| `cpanel/app/lib/routes_system.py` | Add `@admin_required` on `/terminal` |
| `cpanel/app/terminal_mgr.py` | Enforce `session.get('role') == 'admin'` in `terminal_ws` |
| `cpanel/app/lib/routes_docker.py` | Restrict host Docker daemon actions to `admin` |
| `cpanel/app/filemanager_mgr.py` | Fix `_safe_path` (`os.path.commonpath`), symlink/archive-slip protection, target ownership |
| `cpanel/app/hosting_mgr.py` | Add `cgroups` columns to `plans`; call `ensure_user_isolation` in `add_user` / `update_user_plan`; tighten `0710`/`0750` |
| `cpanel/app/user_cleanup_mgr.py` | Call `cleanup_user_isolation(username)` during user deletion |
| `cpanel/app/php_mgr.py` | Route user domains to per-user PHP-FPM sockets/services instead of `www.conf` |
| `cpanel/app/domains_mgr.py` | Ensure new vhosts use per-user PHP sockets and `0710`/`0750` permissions |
| `cpanel/app/process_mgr.py` & `routes_nextjs.py` | Replace root `/root/.pm2` with per-user sandboxed `systemd` units / per-user PM2 + strict ownership checks |
| `cpanel/app/cron_mgr.py` | Execute user crons inside jailed wrapper / `systemd` sandbox |
| `cpanel/app/ftp_mgr.py` | Create new Pure-FTPd users with target user UID/GID (not shared UID `33`) when mapped to a shared hosting account |
| `scripts/install_cpanel.sh` | Enable `sysctl` hardening, `procview` + `hidepid=2`, AppArmor utils, `acl`, and isolation setup on fresh installs |

---

## 5. Live Server Migration Strategy (Existing Installations With Running Websites)

Upgrading an already-running production server **must never auto-migrate websites silently inside `updater_mgr.perform_update()`** (`git pull` + restart). Instead, isolation rollout on existing servers must be an **explicit, admin-triggered, canary-first migration** with per-user backups and 1-click rollback.

### 5.1 Pre-Existing Compatibility Traps to Resolve Before Cutover
1. **Node.js / NVM Path Inside `/root/.nvm`**:
   - `cpanel/app/cpanel.py` currently adds `/root/.nvm/versions/node/.../bin` to `PATH`. Once `/root` is inaccessible to non-root users, any Next.js app relying on `/root/.nvm/.../node` will fail to start.
   - **Migration Action**: Install/symlink a shared read-only Node.js runtime outside `/root` (e.g., `/usr/local/node` / `/usr/bin/node` with `0755`) and point per-user `systemd` Next.js units to it.
2. **Pure-FTPd Virtual Users Mapped to UID `33` (`www-data`)**:
   - `cpanel/app/ftp_mgr.py` currently creates virtual FTP accounts with `pure-pw useradd ... -u 33 -g 33`. Tightening `/home/{username}/public_html` to `0750` (`{username}:www-data`) removes write permissions for UID `33` and leaves shared-UID overlap across FTP users.
   - **Migration Action**: Run `pure-pw usermod <ftp_user> -u <user_uid> -g <user_gid> -m` for every FTP account rooted inside `/home/{username}/`, and update `create_ftp_user` for future accounts.
3. **Existing `www-data` or `root` Owned Uploads/Caches**:
   - Live WordPress/PHP apps often have `wp-content/uploads`, caches, or `.env` files owned by `www-data:www-data` or `root:root`.
   - **Migration Action**: Fix ownership (`chown -R {username}:www-data /home/{username}/public_html`, `0750` dirs with `g+s`, `0640` files) **before** switching PHP-FPM off `www-data`—so live `www-data` workers continue serving with zero downtime during the ownership pass.
4. **Legacy PHP Compatibility (`open_basedir`, `disable_functions`, Sessions)**:
   - Set `open_basedir` to `/home/{username}:/home/{username}/tmp:/usr/share/php:/usr/share/pear` (covering the user's full home directory, not only `public_html`).
   - Keep `disable_functions` configurable (Safe Default vs Strict Mode) so legacy apps needing `proc_open`/`exec` can be toggled per-user without disabling UID/namespace isolation.
   - Switching `session.save_path` from `/var/lib/php/sessions` to `/home/{username}/tmp` means currently signed-in PHP site visitors will simply get a fresh session at cutover.

### 5.2 Staged Rollout Workflow (Admin UI + CLI)
Implement in `isolation_mgr.py` (with an **Isolation & Migration** panel for admins + CLI helper):

1. **Stage 0 — Pre-Flight Audit (Read-Only Dry Run)**:
   - Scan `hosting.db` (`users`, `user_resources`), Apache/Nginx vhosts, active PHP versions, `/root/.pm2` apps, `/root/.nvm` binary usage, Pure-FTPd virtual user UIDs, user crontabs, and file ownership anomalies.
   - Generate a clear readiness report without modifying any live service.
2. **Stage 1 — Non-Breaking Host Hardening (Zero Website Impact)**:
   - Enforce `@admin_required` on `/terminal`, `/terminal/ws`, and host Docker daemon actions; fix `filemanager_mgr.py` path boundary & symlink safety.
   - Provision system-wide Node.js outside `/root`.
   - Apply `/etc/sysctl.d/99-lite-cpanel-hardening.conf` and `/proc` `hidepid=2,gid=procview`.
   - Leave all existing `/var/www/*` admin-owned websites on their existing pool/paths untouched.
3. **Stage 2 — Canary Migration (One User at a Time)**:
   - Admin selects one staging/canary user (`migrate_user_isolation(username)`):
     1. **Snapshot Backup**: Save copies of `{username}`'s Apache/Nginx vhosts, `/root/.pm2` process definition, and Pure-FTPd mapping to `/var/lib/lite-cpanel/isolation_backups/{username}/`.
     2. **Filesystem Prep**: Create `/home/{username}/tmp` (`0700`), set `/home/{username}` (`0710` + `www-data` traverse ACL/group), and fix `public_html` ownership/modes (`0750`/`0640` + `g+s`).
     3. **Pre-Start User PHP-FPM**: Start `lite-php-fpm@{ver}-{username}.service` and verify `/run/lite-php/{username}/php{ver}-fpm.sock` (`www-data:0660`) is active **while live sites still serve on `www.conf`**.
     4. **Atomic Vhost Cutover (Mirroring `php_mgr.set_domain_php_version`)**: Rewrite `{username}`'s Apache (`*.conf`, `*-le-ssl.conf`) and Nginx vhosts to the user socket, run `apache2ctl configtest` & `nginx -t` (auto-restoring backups on any failure), then run graceful `systemctl reload apache2` / `nginx`.
     5. **Next.js Cutover (~1–2s per app)**: Create `lite-nextjs@{domain}.service` (`User={username}`), remove only that app from `/root/.pm2`, start the `systemd` unit, and verify the port is listening.
     6. **FTP, Cron & `cgroups` Limits**: Re-map Pure-FTPd UIDs, wrap user crons, apply `user-{uid}.slice` resource limits, and run a local HTTP/socket smoke check.
   - Provide a **1-Click Revert (`revert_user_isolation(username)`)** that restores the backed-up vhosts, reloads Apache/Nginx, and restores the root PM2 entry if an unexpected compatibility issue occurs.
4. **Stage 3 — Sequential Bulk Migration & Default Enforcement**:
   - Once the canary user is verified healthy, run `migrate_all_users_isolation()` sequentially (per-user failure isolation: an error on one user rolls back only that user and continues/reports cleanly).
   - Enable isolation provisioning by default for all newly created users in `hosting_mgr.add_user`.

---

## 6. Verification Checklist (For When Implementation Begins)

After implementing each phase, verify with **unprivileged test user accounts** (`userA`, `userB`) rather than trusting config inspection alone:

1. **Privilege Escalation Tests (as `userA`)**:
   - `id` inside PHP (`<?php echo shell_exec('id'); ?>` when temporarily testing, or `posix_getpwuid(posix_geteuid())`) -> must report `userA`, **never** `www-data` or `root`.
   - `id` inside Next.js (`process.getuid()`) -> must report `userA`'s UID, **never** `0`.
   - Attempt `sudo`, `su`, or SUID execution inside a PHP/Node/cron process -> blocked by `NoNewPrivileges=yes`.
   - Attempt connecting to `/terminal/ws` with `userA` session cookie -> rejected immediately.
   - Attempt `docker` actions as `userA` -> rejected with `403`/access denied.
2. **Cross-Tenant Isolation Tests (`userA` -> `userB`)**:
   - Read `/home/userB/public_html/wp-config.php` or `.env` -> `Permission denied` / `No such file or directory` (hidden by `ProtectHome=tmpfs`).
   - Read `/etc/shadow`, `/var/lib/lite-cpanel/hosting.db`, `/var/lib/lite-cpanel/.passwords`, `/etc/letsencrypt/live/*` -> blocked by namespace + AppArmor.
   - Run `ps aux` or list `/proc` -> `userA` only sees `userA`'s own PIDs.
   - Create a symlink `/home/userA/leak -> /etc/shadow` and open it in File Manager -> blocked.
3. **Resource & Network Containment Tests**:
   - Trigger high memory/PID usage (`:(){ :|:& };:` or memory allocation) under `userA` -> contained by `user-{uid}.slice` `TasksMax` & `MemoryMax` without affecting `root` or `userB`.
   - Attempt `curl http://127.0.0.1:2083` or `http://127.0.0.1:8081` from `userA`'s PHP/Node process -> rejected by `nftables` `skuid` rules.
4. **Backward Compatibility Migration Test**:
   - Provide an idempotent migration helper (`migrate_existing_users_isolation()`) for servers upgraded from older Lite-cPanel versions so existing users (`queenmary`, `apexsuite`, etc.) are cleanly moved from shared `www-data` / root PM2 into isolated pools and `systemd` units without downtime.

