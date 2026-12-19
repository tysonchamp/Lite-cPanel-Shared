# Updates:

## 20.12.2026 (Suspend/Maintenance, DB Maintenance & Slow Digest, Web Rules, Uptime/SSL, Quotas & Polish)

- **One-Click Fail2ban Integration (`login_security_mgr.py`, `routes_admin.py`, `admin_security.html`)**:
  - Added live Fail2ban status inspection (`get_fail2ban_status()`), one-click **Install & Apply / Re-sync Fail2ban Config** (`apply_fail2ban_integration()`), and **Remove** (`remove_fail2ban_integration()`), syncing full-IP bans (all ports) via a custom CSF action (`/etc/fail2ban/action.d/lite-cpanel-csf.conf`) when CSF is installed or `iptables-allports` otherwise; also switched `_sync_csf_ban()` temporary denials from port `2083`-only to full-IP bans across all ports.

- **Per-User Self-Service Backups (`user_backup_mgr.py`, `run_user_backups.py`, `routes_system.py`, `user_backups.html`, `base.html`)**:
  - Added `/my-backups` (sidebar: **Files & Automation → My Backups** for shared accounts; admins can inspect/manage any account via `?user=<username>`).
  - Lets shared users trigger on-demand backups of `/home/<user>/public_html` and/or selected owned MySQL databases (gzipped `.sql.gz`), download/delete their own snapshots (plus read-only download/restore of matching system backups), and restore from self-service, owned system, or uploaded archives with optional pre-restore safety snapshots and strict RBAC/path-traversal protection.
  - Scheduling and retention are now admin-only (removed **Schedule & Settings** tab and blocked `save_settings` POST for shared accounts); added **Self-Service Keep Latest** (`user_backup_keep_latest`, default `1`) under Admin **Backup Settings** so creating a new manual backup automatically clears the previous self-service backup once it succeeds, plus enforces admin `retention_days`.

- **Account Suspend / Unsuspend & Per-Domain Maintenance Mode (`hosting_mgr.py`, `webrules_mgr.py`, `routes_admin.py`, `routes_auth.py`, `routes_domains.py`, `cpanel.py`, `admin_users.html`, `domains.html`, `domain_rules.html`)**:
  - Added non-destructive `set_user_suspended()` (`users.suspended` / `suspend_reason`), blocking panel & FTP logins and kicking active sessions while preserving all files/DBs, plus one-click **Suspend / Unsuspend** controls on `/admin/users`.
  - Added `503` **Account Suspended** & **Per-Domain Maintenance Mode** pages (`tab=maintenance` on `/domains/rules` + shortcut button on `/domains`) that exempt `/.well-known/acme-challenge/` so Let's Encrypt AutoSSL renewals keep working.
  - Fixed Apache `403 Forbidden` on the `503` maintenance/suspension `ErrorDocument` (`webrules_mgr.py`): moved public HTML status pages to `/var/www/lite-cpanel-status` (`0755` dir / `0644` file), added `<Directory ...> Require all granted </Directory>`, `ProxyPass /__lite_status.html !`, and `Retry-After` header, and synced both `Apache` and `Apache SSL` (`-le-ssl.conf`) vhosts with rollback.
- **Database Auto-Maintenance & Slow Query Digest (`db_maintenance_mgr.py`, `run_db_maintenance.py`, `routes_databases.py`, `databases_maintenance.html`, `base.html`)**:
  - Added admin-only `/databases/maintenance` with 3 tabs (**Slow Query Digest**, **Optimize & Repair Tables**, **Auto-Maintenance Schedule**), normalizing SQL literals into fingerprints to rank top repeated slow queries and running scheduled/manual `OPTIMIZE`/`ANALYZE`/`REPAIR TABLE` via cron.

- **Redirect Manager, Custom Error Pages, Hotlink Protection & `.htpasswd` (`webrules_mgr.py`, `routes_domains.py`, `domain_rules.html`, `domains.html`, `base.html`)**:
  - Added RBAC-scoped `/domains/rules` (linked per domain on `/domains` and under **Web & Domains → Redirects & Rules**) managing 301/302 redirects, custom 403/404/500/502/503 error pages, hotlink protection, and hashed `.htpasswd` basic-auth directories.
  - Emits managed Nginx (`snippets/lite-rules-<domain>.conf`) and Apache (`/etc/apache2/lite-rules/<domain>.conf`) snippets with automatic `nginx -t` / `apache2ctl configtest` validation and rollback on error.

- **Uptime & SSL Expiry Monitor (`monitor_mgr.py`, `routes_admin.py`, `admin_monitors.html`, `base.html`)**:
  - Added `/admin/monitors` checking hosted domains (vhosts, Next.js, Docker) for HTTP/HTTPS status codes, response latency (ms), live TLS certificate expiry (with local Let's Encrypt PEM fallback), and days remaining until renewal.
- **Disk Quota Enforcement & Inode Tracking (`quota_mgr.py`, `routes_admin.py`, `routes_dashboard.py`, `admin_quotas.html`, `dashboard.html`, `base.html`)**:
  - Added `/admin/quotas` detecting `/home` filesystem mount options (`usrquota`/`prjquota` on ext4/XFS), applying kernel limits via `setquota` / `xfs_quota` when active (with advisory tracking + `/etc/fstab` setup guidance otherwise), tracking per-user disk and inode usage, and surfacing **Inodes** and **Quota** directly in the Dashboard **Disk Usage by User** table.
  - Added safe one-click **Setup Kernel Quotas** on `/admin/quotas` (`enable_kernel_quotas()`, `_update_fstab_quota_options()`, `apply_all_saved_quotas()`) to install `quota`/`xfsprogs`, back up `/etc/fstab` with `findmnt --verify` rollback, remount, run `quotacheck`/`quotaon`, and sync saved user limits.
  - Added default-unlimited (`0 = No Limit`) **Disk & Inode Quota** fields (`disk_soft_mb`, `disk_hard_mb`, `inode_soft`, `inode_hard`) to **Hosting Plans** (`hosting_mgr.py`, `routes_admin.py`, `admin_plans.html`) that automatically apply when creating/updating users or editing plans.
  - Fixed spacing/overlap in the **Per-User Disk & Inode Quotas** table (`admin_quotas.html`), verified live `ext4` quota state via `quotaon -pu <mount>` in `get_home_mount_info()`, and added automatic `modprobe quota_v2` / `linux-modules-extra-$(uname -r)` handling inside `enable_kernel_quotas()` (`quota_mgr.py`).

- **Scheduled Security Auto-Updates & Notifications (`os_updates_mgr.py`, `run_os_autoupdate.py`, `routes_system.py`, `server_updates.html`)**:
  - Added unattended scheduled security/kernel APT auto-update configuration synced to root crontab (`# Lite-cPanel OS Security Auto-Update`), optional maintenance-window auto-reboot (`reboot_window_hour`), and Telegram Bot API + SMTP email summaries (with **Send Test Notification** button and secret preservation).
- **Live Log Streaming & Search (`logs_mgr.py`, `routes_system.py`, `live_logs.html`)**:
  - Added `/admin/logs` with allowlisted log sources (Nginx, Apache, MySQL error/slow, syslog, PHP-FPM, Auth, Auto-Update, Backup, Migration, Let's Encrypt) plus dynamic `journalctl` units for `lite-php-fpm-*.service` and `lite-nextjs-*.service`.
  - Supports real-time NDJSON tail streaming (`Start/Stop Live Tail`), search highlighting, level filtering (`All`/`Warnings`/`Errors`), line count selector, auto-scroll, copy, and download.
- **Multi-Server / Cluster Mode (`cluster_mgr.py`, `routes_admin.py`, `admin_cluster.html`)**:
  - Added `/admin/cluster` fleet dashboard combining local node metrics with remote Lite cPanel nodes over SSH (reusing the Ed25519 migration key, custom key, or encrypted password via `SSH_ASKPASS`).
  - Supports remote health probes (OS, uptime, load, RAM/disk, users/domains, service states, pending APT updates) and allowlisted remote actions (`restart_cpanel`, `restart_nginx`, `restart_apache2`, `restart_mariadb`, `restart_isolated_php`, `apt_update`).
- **Dark Mode & White-Label Branding (`branding_mgr.py`, `cpanel.py`, `routes_admin.py`, `admin_branding.html`, `base.html`, `login.html`)**:
  - Added header **Dark / Light Mode** toggle with zero-flash persistence (`localStorage` + Bootstrap `data-bs-theme`) and `/admin/branding` white-label settings (panel name, custom PNG/JPEG/WEBP logo verified by magic bytes, login title/banner, footer text, default theme, and accent color picker applied across sidebar, login, and preview).

- **Collapsible Searchable Sidebar Navigation (`base.html`)**:
  - Converted sidebar sections into collapsible accordion groups with animated chevrons, item counts, active-group indicator dots, **Expand All / Collapse All** controls, and `localStorage` persistence (while always keeping the active route's group expanded).
  - Added a live **Search menu... (`/`)** box that filters items by label, keywords, and section name (auto-expanding matching groups), with `/` focus and `Escape` clear keyboard shortcuts.
  - Added desktop **collapse/expand rail mode** (`266px` ↔ `74px` icon-only rail with hover tooltips and rail search button), keeping mobile drawer behavior intact.

- **Brute-Force Protection, Login Audit Log & IP Restrictions (`login_security_mgr.py`, `routes_auth.py`, `routes_admin.py`, `cpanel.py`, `admin_security.html`, `base.html`)**:
  - Added SQLite-backed `login_security_mgr.py` (stored outside Git at `/var/lib/lite-cpanel/login_security.db`) tracking `login_success`, `login_failed`, `login_blocked_ban`, `login_blocked_allowlist`, `auto_ban`, `manual_ban`, `manual_unban`, and `logout` events with retention pruning.
  - Added automatic brute-force detection and banning (`max_attempts`, `window_minutes`, `ban_duration_minutes`, `0` = permanent), optional CSF firewall sync (`csf -td / -d / -tr / -dr`), and Fail2ban-compatible logging to `/var/log/lite-cpanel-auth.log` with ready-to-copy filter/jail configs.
  - Added optional IP/CIDR allowlist enforcement (`admin_only` or `all_panel` excluding `/static/` and `/api/webhook/`) with anti-lockout checks blocking edits that would lock out the active admin IP, strict `ipaddress` validation, configurable `trust_proxy_headers` (default `False` to prevent spoofing on direct `:2083` access), and a 4-tab `/admin/security` management page linked under **Server Admin → Login Security**.

## 19.12.2026 (OS Updates Dashboard Card & Live APT Package Manager)

- **Admin Dashboard Resource Overview Tiles (`routes_dashboard.py`, `dashboard.html`)**:
  - Added clickable **Overview & Quick Links** KPI tiles on the Root Panel Dashboard showing live counts for **Accounts**, **Domains**, **Next.js Apps**, **Docker Apps**, **MySQL DBs**, **MongoDB**, and **FTP Accounts**, each linking directly to its management page (`/admin/users`, `/domains`, `/nextjs`, `/docker`, `/databases`, `/mongodb`, `/ftp`).

- **OS Updates (APT) Dashboard Card & Dedicated Live Updater (`os_updates_mgr.py`, `routes_system.py`, `routes_dashboard.py`, `server_updates.html`, `dashboard.html`, `base.html`)**:
  - Added an **OS Updates (APT)** status card to the Admin System Dashboard showing total available updates, security patch count, reboot-required badge, OS name, last-checked timestamp, an on-demand refresh button (`apt update`), and a direct link to `/server-updates`.
  - Added a dedicated **OS & Package Updates** page (`/server-updates`, admin-only, linked from the Dashboard card and Server Admin sidebar) listing all upgradable APT packages with search, category filters (`Security`, `Kernel`, `Runtime`, `System`), per-package **Update**, **Security Only**, **Update Selected**, and **Upgrade All (`apt upgrade`)** actions.
  - Streams `apt-get update` and `apt-get upgrade` / `--only-upgrade` non-interactively over NDJSON (`POST /server-updates/check`, `POST /server-updates/upgrade`) with a live animated progress bar and scrolling console log viewer (`NEEDRESTART_MODE=l`, `--force-confdef --force-confold`), concurrency locking, package-name validation, and automatic isolated PHP-FPM pool restarts when PHP packages are upgraded.
  - Added a **Reboot Server** option (`POST /server-updates/reboot`, `trigger_server_reboot()`) in the OS Updates header and Reboot Required banner with a `REBOOT` confirmation modal, active-APT-lock safety guard, delayed detached reboot, and automatic post-reboot reconnect polling.

- **Per-User `lite-php-fpm-<version>-<username>.service` Restart Controls (`isolation_mgr.py`, `routes_admin.py`, `admin_isolation.html`)**:
  - Added `get_user_php_fpm_services()` and `restart_user_php_fpm_service()` in `isolation_mgr.py` and surfaced each isolated user's `lite-php-fpm-<ver>-<user>.service` unit(s) and live status on `/admin/isolation`.
  - Added inline per-service restart icons, per-user **Restart FPM** buttons, and a bulk **Restart All Isolated PHP-FPM** action button.

## 18.12.2026 (Ubuntu 26 / Python 3.14 Compatibility, 4-Tab Backup UI & MySQL Live/Slow Pages)

- **Ubuntu 24 (Python 3.12) & Ubuntu 26 (Python 3.14) Compatibility (`auth.py`, `migration_mgr.py`, `requirements.txt`, `scripts/install_cpanel.sh`)**:
  - Replaced removed PEP 594 stdlib modules (`spwd` and `crypt`) in `auth.py` with thread-safe `libcrypt` `crypt_r` verification (`ctypes` + `hmac.compare_digest`), direct `/etc/shadow` + `getent shadow` lookup, and optional `spwd`/`crypt` fallback on Python <= 3.12.
  - Updated `_safe_extract_tar()` in `migration_mgr.py` to pass `filter="fully_trusted"` when supported (Python 3.12+/3.14 PEP 706) after explicit member & link validation so migration symlinks and permissions behave identically across Ubuntu 24 and 26.
  - Relaxed strict equality pins on `gunicorn>=21.2.0` and `psutil>=5.9.6` in `cpanel/requirements.txt` for Python 3.14 binary wheel compatibility, added `python3-dev gcc` to `scripts/install_cpanel.sh`, and replaced the hardcoded `/usr/bin/python3.12` CSF `csf.pignore` entry with dynamic `python3` binary resolution.

- **Isolated PHP-FPM Pool Reloads on PHP INI & Service Restarts (`isolation_mgr.py`, `php_mgr.py`, `settings_mgr.py`, `routes_dashboard.py`)**:
  - Added `reload_all_user_php_fpm()` in `isolation_mgr.py` and wired it into `save_php_ini_settings()`, PHP extension installs, PHP package updates, raw `php.ini` saves in `settings_mgr.py`, and Dashboard `PHP X.X FPM` restarts (`routes_dashboard.py`) so `lite-php-fpm-<ver>-<user>.service` pools immediately reload updated `php.ini` directives and extensions.
  - Updated `save_php_ini_settings()` to update all active matching directive occurrences in `php.ini` so trailing duplicates cannot mask saved values.

- **Reworked 4-Tab Backup Management & Scope Controls (`backup_mgr.py`, `run_backup.py`, `routes_system.py`, `backups.html`)**:
  - Reorganized `/backups` into four dedicated top-level tabs: **Backup Settings** (general scope, schedule, local, FTP/FTPS/SFTP, and S3 configuration), **Local Backups**, **Remote FTP / SFTP**, and **S3 / Spaces**.
  - Added **Backup Scope** toggles (`backup_mysql` and `backup_files`) so admins can back up **MySQL Databases only**, **Website & Account Files only**, or **both**, with validation ensuring at least one scope remains enabled.
  - Added **FTP / FTPS / SFTP** protocol selection (`ftp_protocol`), automatic default port switching (`21`/`22`), OpenSSH batch SFTP upload/listing/download (`sftp_run_batch` via `SSH_ASKPASS`), a new `/backups/ftp-list` endpoint, and full restore support from remote FTP/FTPS/SFTP archives.

- **Dedicated MySQL Live Queries & Slow Query Log Pages (`database_mgr.py`, `routes_databases.py`, `databases_live.html`, `databases_slowlogs.html`, `databases.html`, `base.html`, `dashboard.html`)**:
  - Moved **MySQL Slow Query Logs** to a dedicated page (`/databases/slow-logs`, `databases_slowlogs.html`) with search filtering, per-DB `.log` download (`/databases/slow-logs/download/<db_name>`), Admin global `FILE` capture config, and per-DB enable/disable/view/clear controls.
  - Added a dedicated **MySQL Live Queries & Connections** page (`/databases/live`, `databases_live.html`) backed by `/api/databases/live` and `/api/databases/kill`: shows live Connections, Running Queries, Slow Queries, Queries/s, Uptime, per-user & per-DB connection breakdown pills, `SHOW FULL PROCESSLIST` with `Hide Sleep` & search filters, full SQL inspector modal, configurable auto-refresh (`2s`/`5s`/`Paused`), and RBAC-scoped `KILL QUERY` / `KILL` thread controls (strictly scoped to owned DBs/users for shared accounts).


## 17.12.2026 (Admin Dashboard Telemetry, PHP-FPM & MySQL Slow Log Managers)

- **Enhanced Admin System Dashboard (`routes_dashboard.py`, `dashboard.html`)**:
  - Added CWP-style operational overview cards on the Root Panel Dashboard: **cPanel Update Status** (local/remote Git commit + on-demand Check button), **Automated Backups** (enabled/disabled, schedule, targets, and last backup timestamp), and **AutoSSL (Let's Encrypt)** renewal status (`Crontab` / `Systemd Timer`).
  - Added live-updating (3s polling via `/api/sysinfo`) **Network Bandwidth** card (primary NIC RX Download / TX Upload since boot) and **MySQL / MariaDB** telemetry card (`Connections`, `Slow queries`, `Queries / s`, `Uptime`).
  - Added **Disk Details** filesystem mount usage table (`df` usage bars, Used/Free/Size) and **Disk Usage by User** table (`/home/<user>` usage with background cache + on-demand refresh endpoint `/api/dashboard/refresh-metrics`).

- **Per-User & Per-Database MySQL Slow Query Log Splitter (`database_mgr.py`, `run_mysql_slowlog_sync.py`, `routes_databases.py`, `databases.html`)**:
  - Added Admin global MariaDB slow query log configuration (`slow_query_log`, `long_query_time`, `log_queries_not_using_indexes`, strictly `log_output = FILE`) persisted via `/etc/mysql/mariadb.conf.d/99-lite-cpanel-slowlog.cnf` alongside a 1-minute `/etc/cron.d/lite-cpanel-mysql-slowlog` splitter runner.
  - Added an incremental inode/offset-tracked slow query parser (`sync_mysql_slow_logs`) that routes entries by `Schema:` / `USE <db>` / single-DB `User@Host` into separate per-database files (`/home/<username>/tmp/mysql-<db>-slow.log` owned `<username>:<username>`, `0o640`, or `/var/log/lite-cpanel/mysql_slowlogs/` for admin DBs), with per-DB Enable/Disable toggles, on-demand Sync & View modal (`/api/databases/slowlog`), and Clear controls for both shared users and Admin.

- **Per-User & Global PHP-FPM Slow Log Manager (`isolation_mgr.py`, `php_mgr.py`, `routes_php.py`, `php.html`, `dashboard.html`)**:
  - Added a **PHP-FPM Slow Log** tab (`/php?tab=slowlog`) accessible to both **shared users** (for their own isolated PHP-FPM pools) and **Admin** (for any user's isolated pool as well as global `www.conf` pools).
  - Persists per-user slow log state and threshold (`1s`–`60s`) in SQLite `php_slowlog_settings`, writes `slowlog = /home/<user>/tmp/php<ver>-fpm-slow.log` and `request_slowlog_timeout` into isolated pool configs (`/etc/lite-cpanel/php-fpm/<ver>/<user>.conf`), gracefully skips any stale uninstalled PHP-FPM versions with a warning while marking them `Not Installed`, sets `kernel.yama.ptrace_scope = 1` and `ptrace peer=lite-cpanel-user-php,` in AppArmor so isolated FPM masters can trace their own worker processes, and provides an in-panel slow log viewer and clear action.


## 16.12.2026 (Remote Curl Bootstrapper, Lite-cPanel Data Migration Tool, Git CI/CD Pipeline, Backup & Restore Upgrade, MySQL User Management & Large DB Import)

- **Lite cPanel to Lite cPanel Data Migration Tool (`migration_mgr.py`, `routes_migration.py`, `admin_migration.html`, `base.html`, `dashboard.html`, `cpanel.py`, `install_cpanel.sh`)**:
  - Added an admin-only **Server Migration** module (`/admin/migration`) supporting both **Direct SSH Server-to-Server Transfer** (CWP-to-CWP style pull using Root Password, auto-generated Ed25519 Server Migration Key, or custom Private Key) and **Portable Migration Bundles** (`.tar.gz` export/preview/import in `/backup/migrations/`).
  - Scans source Lite cPanel servers (`hosting.db`, home sizes, PHP versions, SSL certs, DNS zones, DBs) with local conflict detection (`Skip Existing` vs `Overwrite / Merge`).
  - Migrates hosting plans, Linux users + shadow password hashes, `/home/<user>` files (`rsync` with `tar`-over-SSH fallback and `lchown` safety), Nginx/Apache vhosts (with PHP socket compatibility fallback and Next.js/Docker port remapping), Let's Encrypt SSL certificates, MySQL/MariaDB dumps + `SHOW CREATE USER`/`SHOW GRANTS`, MongoDB archives, Pure-FTPd accounts, cron jobs, BIND9 DNS zones + global nameserver settings (with automatic Old IP -> New IP `A` record rewriting), Git CI/CD repos & SSH deploy keys, CSF lists, backup config, and `systemd`/`cgroups v2` user isolation.
  - Added `rsync` and `openssh-client` to `scripts/install_cpanel.sh`.

- **Remote `curl` Bootstrap Installer (`setup.sh`, `README.md`)**:
  - Added `setup.sh` for one-command installation (`curl -fsSL https://raw.githubusercontent.com/tysonchamp/Lite-cPanel-Shared/main/setup.sh | bash`): validates root/APT support, auto-installs `git` and `ca-certificates` if missing, clones or fast-forward updates the repository under `/opt/Lite-cPanel-Shared`, sets executable permissions, and executes `install.sh` non-interactively.

## 16.12.2026 (Git CI/CD Pipeline, Backup & Restore Upgrade, MySQL User Management & Large DB Import)

1. **Git CI/CD & Auto-Deploy Pipeline (`cicd_mgr.py`, `routes_cicd.py`, `cicd.html`, `cpanel.py`)**:
   - Added full Git Continuous Integration / Continuous Deployment (**Git CI/CD**) across **Domains**, **Next.js Apps**, and (admin-only) **Docker Apps**, with Quick Pull triggers from domain/app tables and navigation in `base.html` + `dashboard.html`:
     - Supports **Public HTTPS**, **SSH Deploy Keys** (per-repo `ed25519` keypairs in `/var/lib/lite-cpanel/cicd/keys`), and **HTTPS Access Tokens**.
     - **Multi-Tenant & User Isolation Safe**: Shared user repos enforce strict `/home/<user>/public_html` containment (`is_path_allowed_for_user`), scope private SSH keys (`0o600 <user>:<user>` inside `0o711` traversal dir), drop privileges to `<owner>` UID/GID when executing `git`, `composer`, `run_npm_command`, and custom post-deploy hooks, restrict Docker Compose deploys to `admin`, and reload isolated `lite-nextjs-*.service` / `lite-php-fpm-*.service` units (with PM2 / global PHP-FPM fallback).
     - **Webhook Auto-Deploy (`POST /api/webhook/<token>`)**: CSRF-exempt endpoint validating GitHub HMAC (`X-Hub-Signature-256` / `X-Hub-Signature`), GitLab (`X-Gitlab-Token`), and branch refs (`refs/heads/<branch>`), with live auto-polling deployment logs (`/cicd/logs/<repo_id>`).

2. **Backup Module Upgrade (`backup_mgr.py`, `run_backup.py`, `routes_system.py`, `backups.html`)**:
   - **Persistent External Configuration (`ensure_backup_config_migrated`)**: Migrates and stores `backup_config.json` outside the Git repo (`/var/lib/lite-cpanel/backup_config.json` when root, `0o700` dir / `0o600` file) so panel Git updates never reset backup settings.
   - **Predefined Safe Schedule Presets (`BACKUP_SCHEDULE_PRESETS`, `ALLOWED_BACKUP_CRONS`)**: Replaced free-form cron input with validated schedule presets (from `Disabled` through `Hourly`, `Daily`, `Weekly`, `Monthly`) and legacy schedule warning banner + live JS cron expression preview.
   - **S3 Folder Prefix & Automated S3 Cleanup (`s3_path`, `s3_retention_days`, `normalize_s3_prefix`, `cleanup_s3_backups`)**: Added configurable bucket subfolder prefix (`s3_path`), trimmed `s3_endpoint`/`s3_bucket`/`s3_region`, and automated S3/Spaces expiration cleanup matching Lite-cPanel timestamped `.sql`/`.tar.gz` objects.
   - **Shared User Web Root Backups & Admin Enforcement**: Updated `run_backup.py` to also archive shared user web roots (`/home/<user>/public_html` -> `accounts/<user>/<user>-<timestamp>.tar.gz`) alongside `/var/www`, and enforced `@admin_required` on `/backups`.
   - **Backup Restore Engine & UI (`backup_mgr.py`, `routes_system.py`, `backups.html`)**: Added background-executed restore support (`/backups/restore`, `/backups/restore-status/<job_id>`, `/backups/download`, `/backups/s3-list`, `/backups/log`) for MySQL databases (`.sql` / `.sql.gz`, with optional auto-create DB), shared user accounts (`/home/<user>/public_html` with user UID/GID ownership preservation), and domain folders (`/var/www/<domain>`), across **Local Backups**, **Remote S3 / Spaces Backups**, and **Upload & Restore** archives, with Tar-Slip/symlink validation, optional pre-restore safety snapshots in `/backup/pre-restore/`, merge vs. clean-replace extraction, and live log viewing.

3. **MySQL User Management & Large Database Import (`database_mgr.py`, `routes_databases.py`, `databases.html`)**:
   - Added full MySQL user management scoped safely for shared hosting accounts:
     - **Attach User to Database** (`attach_user`): attach new or existing users (auto-prefixed `<username>_` for shared users) with host restriction (`localhost`, specific IP, or `%`) and **Read Only** (`SELECT, SHOW VIEW`) vs **Read & Write** (`ALL PRIVILEGES`).
     - **Modify Permissions** (`set_permissions`), **Detach User** (`detach_user`, with optional permanent user deletion), **Delete MySQL User** (`delete_user`), and a **Database Users** overview table (`get_all_users_details`, `get_all_mysql_users`), blocking modifications to `SYSTEM_USERS` and enforcing tenant database ownership (also releasing plan database quotas on deletion).
   - Added **Large Database Import** (`/databases/import`, `/databases/import-status/<job_id>`):
     - Supports `.sql`, `.sql.gz`, `.gz`, and Zip-Slip-validated single-SQL `.zip` archives via either browser upload (up to 1 GB with XHR upload progress) or direct **Server / Home File** selection (streaming multi-GB SFTP/FTP dumps without proxy timeout/size issues).
     - Streams payloads directly into the native `mysql`/`mariadb` CLI in a background worker (`--defaults-extra-file`, `--max-allowed-packet=512M`, optional `FOREIGN_KEY_CHECKS=0` and `--force`) with live job status polling.

## 15.12.2026 (User Control Panel Home, Modern UI Overhaul, Main Domain Type Selection & Next.js Build Fixes)

   - **Isolated PHP-FPM 503 Fix (`isolation_mgr.py`, `routes_admin.py`, `admin_isolation.html`)**:
     - Fixed two root causes causing `lite-php-fpm-*` units to crash-loop with `78/CONFIG` / `503 Service Unavailable`: (1) running `php-fpm -t` as `root` previously created `/home/<user>/tmp/php*-fpm-error.log` owned by `root:root`, causing `Permission denied (13)` when the unprivileged `User=<user>` unit started; (2) `listen.owner = www-data` / `listen.group = www-data` failed with `EPERM` inside `NoNewPrivileges=yes` / `CapabilityBoundingSet=` units.
     - Fixed by validating `php-fpm -t` as the target user + fixing `error_log` ownership, creating setgid `2750 <user>:www-data` runtime directories in `/run/lite-php/<user>` persisted via `/etc/tmpfiles.d/lite-cpanel-php-<user>.conf` + `ReadWritePaths=`, removing `listen.owner`/`listen.group` (so newly created `0660` sockets inherit `www-data` group automatically for Apache), adding `/tmp/** rwk` in `lite-cpanel-user-php` AppArmor, updating both AppArmor profiles from `deny network raw` to `network netlink raw`/`dgram` + `deny network inet raw`/`inet6 raw` so Next.js 16 `uv_interface_addresses()` works instead of throwing `ERR_SYSTEM_ERROR (13)`, adding `m` (`mmap` exec for `.node` native addons) and shell/env paths in `lite-cpanel-user-node` + stopping conflicting root PM2 units in `provision_user_nextjs_service`, prefixing optional systemd bind paths with `-`, and adding **Repair Isolated Services** in `/admin/isolation`.

2. **User Control Panel Home & Modern UI/UX Overhaul (`base.html`, `dashboard.html`, `login.html`, `routes_dashboard.py`)**:
   - Replaced the system process monitor on shared user logins with a categorized **Control Panel Home** (`dashboard.html`) featuring instant `/` search filtering, clickable tool tiles across **Files**, **Domains & DNS**, **Software & Applications**, **Databases**, **Metrics & Automation**, and **Account & Security**, plus a right-hand **General Information & Plan Quotas** sidebar (`user_summary` in `routes_dashboard.py`) showing primary domain/type, home disk usage, resource usage bars, and cgroups CPU/RAM/task caps.
   - Restricted global `ps aux` process listing in `/api/sysinfo` to `admin` sessions only and added a **Root Panel** quick-actions strip to the Admin Dashboard.
   - Upgraded global UI/UX styling across `base.html` and `login.html` with `Plus Jakarta Sans` typography, active sidebar route highlighting, categorized sidebar navigation sections, responsive mobile sidebar drawer, sticky frosted top bar, refined cards/tables/buttons/modals, and a modernized login screen.

2. **Main Domain Type Selection for Users (PHP/HTML, Next.js, Docker)**:
   - Added **Main Domain Type** (`domains`, `nextjs_apps`, `docker_apps`) support to shared user creation and account editing (`hosting_mgr.py`, `routes_admin.py`, `admin_users.html`):
     - Admins can now choose whether a new user's `main_domain` is provisioned as a **PHP / HTML Website**, **Next.js App** (auto-allocated port `3000+` + reverse proxy), or **Docker App** (auto-allocated port `9000+` + reverse proxy).
     - Added `main_domain_type` migration on `users`, cross-type uniqueness validation, and `update_user_main_domain_type` in **Manage Users -> Edit Account** so existing users (e.g., accounts running Next.js or Docker apps) can be switched cleanly while preserving matching proxy/SSL configurations and syncing `user_resources` counts.
     - Updated `nextjs_mgr.py`, `docker_mgr.py`, `domains_mgr.py`, `routes_dashboard.py`, and `nextjs.html`/`docker.html` to recognize main domains across PHP/HTML, Next.js, and Docker, filter `# DOCKER_APP` vhosts from PHP/HTML Domains, track Docker traffic, protect proxy main domains from accidental standalone deletion, and skip empty Next.js systemd activation on initial auto-isolation until `package.json` exists.
   - **Next.js Build & Process Manager Fix (`process_mgr.py`, `routes_nextjs.py`, `processes.html`)**:
     - Hardened `run_npm_command` to detect missing `package.json`, auto-repair non-executable `node_modules/.bin/*` scripts and non-traversable `node_modules` directories (`chmod +x` after ZIP uploads or `644`/`660` permission fixes), prepend `<app_path>/node_modules/.bin` to `PATH`, auto-install `devDependencies` (`npm install --include=dev`) or auto-rebuild stale/corrupt `node_modules` when `next`/`react` is missing, detect missing `react` in `package.json`, set per-user `NPM_CONFIG_CACHE`, reclaim root-owned `node_modules`/`.next` in user homes, and strip `npm notice` spam.
     - Updated `processes.html` and `routes_nextjs.py` to display the exact target app directory (`App directory: ...`), auto-select single domains, and provide visible **NPM Install**, **Clean Install** (`npm_clean_install`), **NPM Build**, and **Start App** buttons.

## 15.12.2026 (User Account & Process Isolation Module, Code Editor & File Manager Enhancements)

1. **User Account & Process Isolation (`isolation_mgr.py`, `/admin/isolation`)**:
   - Added a dedicated **User Isolation & Kernel Hardening** module (`isolation_mgr.py`, `admin_isolation.html`, `routes_admin.py`) supporting:
     - **Host Kernel Hardening**: `sysctl` hardening (`/etc/sysctl.d/99-lite-cpanel-hardening.conf`), `/proc` `hidepid=2,gid=procview`, AppArmor profiles (`lite-cpanel-user-php`, `lite-cpanel-user-node`), and shared Node.js runtime exposure outside `/root/.nvm`.
     - **Sandboxed Per-User PHP-FPM, Next.js & Cron Jobs**: `systemd` service units per `(user, php_version)` and per Next.js domain plus sandboxed per-job `systemd` timers/services (`lite-cron-*`) for user cron jobs (`cron_mgr.py`, `cron.html`) with `ProtectSystem=strict`, `ProtectHome=tmpfs`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectProc=invisible`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`, `RestrictSUIDSGID=yes`, and AppArmor confinement, wired into `php_mgr.py`, `domains_mgr.py`, and `routes_nextjs.py`.
     - **Hosting Plan `cgroups v2` Limits**: Added `cpu_quota_percent`, `memory_max_mb`, `tasks_max`, and `io_weight` to `plans` (`hosting_mgr.py`, `admin_plans.html`) applied to `user-{uid}.slice`.
     - **Canary-First Live Server Migration & 1-Click Rollback**: Pre-flight dry-run audit (`audit_isolation_readiness`), vhost snapshot backups, atomic Apache/Nginx `configtest`/`nginx -t` cutover (`migrate_user_isolation`), Pure-FTPd UID remapping, `revert_user_isolation`, and `cleanup_user_isolation` integration in `user_cleanup_mgr.py`.
   - **Privilege Escalation Closures**: Enforced `@admin_required` and admin WebSocket checks on `/terminal` and `/terminal/ws` (`routes_system.py`, `terminal_mgr.py`), restricted host Docker daemon controls to `admin` (`routes_docker.py`, `docker.html`), scoped `/processes` and `npm` execution (`process_mgr.py`, `routes_nextjs.py`), and mapped `/home/<user>` Pure-FTPd virtual accounts to the user's UID/GID (`ftp_mgr.py`).

1. **Copy, Move & Bulk Delete Files/Folders**:
   - Added `copy_entries`, `move_entries`, `delete_entries`, and `list_subdirs` in `filemanager_mgr.py` with overwrite control, self/subdirectory recursion prevention, and shared-user ownership preservation.
   - Added `copy`, `move`, `bulk_delete`, and `/filemanager/dirs` endpoints in `routes_filemanager.py` plus toolbar bulk **Copy**/**Move**/**Delete**, per-row **Copy**/**Move** actions, and an interactive destination folder browser modal in `filemanager.html`.
2. **File Manager Code Editor, Path Safety, Ownership & Bug Fixes**:
   - Upgraded the File Manager text editor (`filemanager.html`) to **Ace Code Editor** with automatic syntax highlighting for PHP, JS/TS/JSX/TSX, Python, HTML, CSS/SCSS, JSON, YAML, SQL, Bash/`.env`, Nginx, Apache/`.htaccess`, INI/Conf, XML/SVG, Markdown, and Dockerfile, plus dark/light themes, font size selector, word wrap, Find & Replace (`Ctrl+F`/`Ctrl+H`), fullscreen toggle, cursor position, `Ctrl+S` save shortcut, and `<textarea>` fallback.
   - Added **Owner : Group** column in `filemanager.html` (`list_dir` in `filemanager_mgr.py`), content-based text vs. binary file detection in `read_file`, path-aware auto-ownership (`infer_home_owner_username` / `_get_session_uid_gid`), and a **Fix Permissions & Ownership** modal (`fix_access_entries` / `chown_entries`): shared users automatically apply ownership to their own detected account without entering username/group, with preset (`755/644`, `770/660`, `700/600`, or keep) and 3-digit custom octal `chmod` options, while admins can also specify target user/group.
   - Replaced prefix-based `startswith` checks in `_safe_path` with `os.path.commonpath` containment to prevent username prefix collisions, hardened `get_root_dir` to fail closed on invalid usernames, and prevented deleting/renaming root directories or following symlinks on delete.
   - Added pre-extraction zip-slip/tar-slip member and symlink validation in `decompress_entry`, fixed non-admin breadcrumbs and **Up** button boundaries, fixed URL encoding on special-character paths, removed duplicate flash alerts, and fixed `compress` form path handling.

## 09.12.2026 (Password Generator & User Password Reset/Change)

1. **Password Generator, Visibility Toggle & Clipboard Copy**:
   - Added centralized strong password generator utilities (`generateStrongPassword`, `togglePasswordVisibility`, `copyPasswordField`, `fillGeneratedPassword`) in `base.html` using `window.crypto.getRandomValues`.
   - Added password generator, show/hide toggle, and copy buttons to **FTP Management** (Create FTP User & Change Password modal), **Databases** (Create Database & Change Password modal), **MongoDB** (Create User & Change Password modal), and **Manage Users** (Create Shared User & Reset Password modal).
2. **User Password Reset & Self-Service Password Change**:
   - Added an admin **Reset / Change Password** action and modal in **Manage Users** (`admin_users.html`, `routes_admin.py`, `hosting_mgr.py`) with optional matching Pure-FTPd/SFTP password synchronization, plus a **Change Root Password** button in Manage Users.
   - Added a dedicated **Change Password** sidebar page (`/account/password`, `account_password.html`), top-header **Change Password** modal (`/account/change-password`, `routes_auth.py`, `base.html`), and shared `change_system_password` verification helper (`auth.py`) so both shared users and `root` can update their own passwords.
   - Added a dedicated **Root Account Password** card in **Settings** (`settings.html`, `routes_system.py`) with `@admin_required` protection.

## 11.11.2026 (BIND9 DNS Server, Nameserver Management, Multi-PHP Manager & Lifecycle Cleanup)

1. **Multi-PHP Manager (`7.0`–`8.5`)**:
   - Added a complete Multi-PHP Manager (`php_mgr.py`, `routes_php.py`, `templates/php.html`) supporting PHP `7.0` through `8.5` across **Hybrid**, **Nginx**, and **Apache** stacks.
   - Supports per-domain and bulk domain PHP switching (or `Inherit System Default`), system default CLI/Nginx/Apache switching, PHP-FPM service controls (start/stop/restart/reload), extension management, and clean uninstallation of non-default unused versions.
   - Added an interactive **PHP INI Editor** for core directives (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `max_input_time`, `max_input_vars`, `display_errors`, `date.timezone`) per PHP version and SAPI (`fpm`, `apache2`, `cli`).
2. **Sury PHP Repository & Isolated APT Package Pinning**:
   - Switched PHP repository provisioning in both `scripts/install_cpanel.sh` and `php_mgr.py` to `packages.sury.org/php` over IPv4-first HTTPS with GPG keyring verification and a manual PGP key import fallback in the UI.
   - Added permanent unversioned PHP metapackage pins (`/etc/apt/preferences.d/99-lite-cpanel-php`) alongside scoped per-install/per-upgrade series pinning and `apt-mark manual` preservation for versioned PECL extensions (such as `php*-mongodb`), preventing unintended installations of newer PHP releases (`8.4`/`8.5`) and `php-common` conflict breaks on Ubuntu 24.04.
3. **PHP Version Updater**:
   - Added APT policy update checking (`apt-cache policy`) and streaming `--only-upgrade` package updates for individual PHP versions or all installed versions simultaneously, preserving running PHP-FPM states and CLI `update-alternatives`.
4. **Comprehensive User Deletion Cleanup (`user_cleanup_mgr.py`)**:
   - Deleting a shared user from Manage Users now cleans up all associated system resources in safe order: PM2 processes, Docker Compose stacks/containers/volumes/images, Nginx/Apache virtual hosts, Let's Encrypt certificates, domain logs, MySQL/MariaDB databases & users, MongoDB databases & users, Pure-FTPd/SFTP accounts & jail symlinks, user crontabs, running OS processes, and the Linux user/group and `/home/<user>` directory, with structured summary/warning reporting.
5. **Domain & Next.js App Deletion Lifecycle**:
   - Added virtual host deletion on the **Domains** page (`domains_mgr.py`, `routes_domains.py`, `domains.html`) for both `root` (`admin`) and shared users (for their addon domains), cleaning up Nginx/Apache vhosts, Certbot certs, domain logs, document roots, and `user_resources` tracking.
   - Merged `-le-ssl.conf` detection cleanly under `Apache SSL` (eliminating duplicate `-le-ssl` rows) and enforced strict protection preventing standalone deletion of any account's primary `main_domain`, even by `root`.
   - Upgraded Next.js app deletion (`nextjs_mgr.py`) to stop/remove matching PM2 processes, delete proxy vhosts/SSL/logs, release allocated ports, and safely delete the app directory (preserving `public_html` when attached to a `main_domain`).
6. **Admin-Only Access Hardening**:
   - Enforced `@admin_required` and strict `role == 'admin'` checks on sensitive routes and installers (ModSecurity, MongoDB & Mongo Express install/credentials access, global PM2 installation, Multi-PHP management tabs/API/actions, Hosting Plans, Manage Users, System Settings, Firewall, Backups, and Web Terminal) and updated blueprint-namespaced auth redirects.
7. **BIND9 DNS Server, Root Nameserver Management & Per-User DNS Manager**:
   - Added a complete authoritative BIND9 DNS server module (`dns_mgr.py`, `routes_dns.py`, `templates/dns.html`) with pre-commit `named-checkzone` / `named-checkconf` validation, CNAME exclusivity checks, RFC 1035 multi-chunk TXT formatting, last apex `NS` protection, non-recursive hardening (`recursion no`, `allow-transfer { none; }`), and streaming in-panel BIND9 installation plus `install_cpanel.sh` provisioning.
   - Added **Root Nameserver Management** (`?tab=nameservers` & sidebar **Nameservers (NS)** shortcut for `root`): configure global `NS1`–`NS4` nameservers and glue IPv4s, default IPv4/IPv6, hostmaster email, default TTL, auto-create toggle, automatic glue `A` record sync, one-click bulk zone synchronization, BIND9 service controls, and CSF TCP/UDP Port 53 opening.
   - Added a dedicated **DNS Manager** sidebar menu (`/dns`) accessible to all users: shared hosting users can initialize and manage DNS zones (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, `CAA`), SPF/DMARC/CAA quick presets, zone enable/pause, reset, and raw zone previews strictly scoped to their own domains.
   - Wired automatic DNS zone creation and deletion hooks into `domains_mgr.py`, `nextjs_mgr.py`, `docker_mgr.py`, `user_cleanup_mgr.py`, `routes_dashboard.py` service status/restart, and `settings_mgr.py` BIND config editing.

## 29.08.2026 (Multi-User, Hosting Plans, Docker & Modular Architecture Update)

1. **Multi-User Hosting & Quota Enforcement**: Introduced SQLite-backed Hosting Plans (`max_domains`, `max_databases`, `max_mongodb`, `max_nextjs`, `max_docker`), isolated shared user accounts, automated `main_domain` virtual host + home web-root provisioning, auto-created jailed SFTP/FTP accounts, and tenant-scoped views across domains, databases, MongoDB, cron, and traffic stats.
2. **Docker Manager**: Added Docker container controls (`start`, `stop`, `restart`, `remove`, container run), `docker compose` execution, automated port allocation (`9000+`), and Apache/Nginx reverse-proxy mapping with SSL support.
3. **Modular Flask Blueprints**: Refactored panel routing into dedicated modules under `cpanel/app/lib/` (`routes_auth`, `routes_dashboard`, `routes_domains`, `routes_databases`, `routes_nextjs`, `routes_filemanager`, `routes_system`, `routes_wordpress`, `routes_admin`, `routes_docker`).
4. **Next.js, WordPress & SFTP Refinements**: Added domain-derived document roots and automated port allocation (`3000+`) for Next.js apps, NVM Node.js integration, custom document roots with isolated ownership for WordPress, and symlinked per-group SFTP chroot jails.
5. **DNS Study**: Added `dns_management_study.md` evaluating future DNS management integration.

## 23.04.2026 (Security & Framework Optimization Update)

1. **Jailed SFTP (Chroot)**: Implemented ChrootDirectory for FTP users, restricting them to their home directories and enhancing server security.
2. **Private Group Isolation**: Refactored FTP user management to assign unique private groups to each user, ensuring total data privacy and preventing cross-account access.
3. **Global Security Shield**: Added an automated "Security Hardening" feature. This blocks access to all dotfiles (including `.env`) via web requests and disables directory indexing (Autoindex) on both Apache and Nginx.
4. **Framework Permission Fixes**: Enhanced the File Manager to automatically apply secure 770/660 permissions to web roots and specific framework directories (e.g., `/storage`, `/bootstrap/cache` for Laravel), resolving "Permission denied" errors.
5. **Performance & Reliability**:
   - Integrated a background caching worker for the Dashboard to pre-fetch system metrics, reducing load time by up to 90%.
   - Added automatic service restarts (Apache/Nginx/PHP-FPM) triggered by permission changes to ensure changes take effect immediately.
   - Fixed "Connection reset by peer" errors in SFTP by resolving path resolution logic.

21.04.2026 (Major UI & Analytics Update)

1. **Slick Modern UI/UX**: Completely redesigned the dashboard and sidebar with a premium midnight-gradient aesthetic, refined typography (Inter), and glassmorphism-inspired cards.
2. **Web Traffic Analytics**: Integrated **GoAccess** for real-time web traffic monitoring. Added a dedicated Traffic Monitor module providing per-domain hits, unique visitors, bandwidth stats, and full interactive HTML reports.
3. **Process Manager Hardening**: Implemented **Automatic PM2 Resurrection** on system boot and hardened NVM environment paths to ensure Node.js/Next.js applications persist across system restarts.
4. **Advanced System Metrics**: Expanded the server information module to display CPU clock frequency, platform details (Architecture/KVM), and full OS Distro names (e.g., AlmaLinux/Ubuntu).
5. **Security Log Parsing**: Enhanced SSH login audit logs with dual-format timestamp parsing (ISO/Syslog) for clean, human-readable security event monitoring.
6. **Terminal UX**: Upgraded the web terminal with a custom minimalist scrollbar and improved container styling for a pro-developer feel.
7. **Infrastructure Refactoring**: Migrated to a centralized `base.html` architecture to improve panel stability and eliminate template-related Internal Server Errors.

21.04.2026 (Initial Release)

1. Implemented a full **Node.js Process Manager** powered by PM2, allowing live monitoring and control of background applications.
2. Updated **Certbot** installation to the official Snap-based method for improved reliability on Ubuntu 22.04 and 24.04.
3. Enhanced **SSL Generation** with smart webserver detection (Apache vs Nginx) and automated DNS verification for subdomains to prevent NXDOMAIN failures.
4. Improved **System Health** dashboard with a persistent log viewer in Settings that ensures core log tabs are always accessible.
5. Added NVM path auto-detection to ensure `npm` and `node` are always available to the panel even when installed via version managers.
6. Established strict **Project Guidelines** to ensure production-ready standards for future developments.


13.04.2026

1. Script has been updated to 3.0. Major changes has been done to support latest Ubuntu LTS versions and latest webmin versions. Also added support for installing certbot for ssl certificates.
2. Added support for interactive menu to choose options during installation.
3. Improved error handling and logging for better troubleshooting.
4. Auto Installation of MariaDB & phpMyAdmin.
5. updated readme and documentation for better clarity.
6. Added multiple stack options including NGINX and hybrid configurations.
7. Added support for installing CSF firewall.
8. Added support for installing ModSecurity firewall.
9. Added support for installing Fail2Ban.
10. Added support for installing UFW firewall.
11. Added support for installing Nginx.
12. Added support for installing PHP.
13. Added support for installing MariaDB.
14. Added support for installing phpMyAdmin.
15. Added support for installing Certbot.
16. Added support for installing Webmin.
17. Added support for installing FTP.
18. Added support for installing SSH.

24.01.2016

1. Script has been updated to 1.0 with some new changes. Now users will have choice on installing webmin control panel and ssl certificates. Also http and https apache file config has been splited into two files for better management.

27.01.2016

1. Script has been updated to 1.1. Some minor changes has been done and permission checking has been added.

13.11.2025

1. Script has been updated to 2.0. Major changes has been done to support latest Ubuntu LTS versions and latest webmin versions. Also added support for installing certbot for ssl certificates.
2. Added support for interactive menu to choose options during installation.
3. Improved error handling and logging for better troubleshooting.
4. Auto Installation of MariaDB & phpMyAdmin.
5. updated readme and documentation for better clarity.
6. Added multiple stack options including NGINX and hybrid configurations.
