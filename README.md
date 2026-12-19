<p align="center">
  <img src="cpanel/app/static/logo.png" alt="Lite cPanel Logo" width="260">
</p>

<h1 align="center">Lite cPanel</h1>

<p align="center">
  A lightweight, open-source web hosting control panel for Linux servers.<br>
  Install a full LAMP/LEMP stack and manage your server from a clean, modern web interface.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" />
  <img src="https://img.shields.io/badge/Flask-3.x-lightgrey?logo=flask" />
  <img src="https://img.shields.io/badge/Ubuntu-20.04%2B-orange?logo=ubuntu" />
  <img src="https://img.shields.io/badge/License-GPL--3.0-green" />
  <img src="https://img.shields.io/badge/Status-Active-brightgreen" />
</p>

---

## Screenshot

![Lite cPanel Dashboard](screenshot.png)

---

## What is Lite cPanel?

**Lite cPanel** is a self-hosted, open-source server management panel built on Python (Flask). It is designed for developers and system administrators who need a simple, fast, and dependency-light alternative to heavy commercial control panels like cPanel/WHM or Plesk.

It bundles a full automated LAMP/LEMP stack installer alongside a browser-based management interface — all in a single deployable unit.

---

## Features

### 🖥️ Dashboard
- **Modern Control Panel Home & Root Panel** — Categorized tool grid with instant `/` search filtering, clickable feature cards, plan quota/cgroups sidebar for shared users, and a **Root Panel** quick-actions bar on Admin logins
- Real-time **CPU, RAM, and Disk** usage meters and auto-refreshing top-10 process table (Admin only for global OS process list)
- **Platform Health & Live Telemetry** *(Admin only)* — CWP-style operational cards for **cPanel Update Status** (with on-demand check), **Automated Backups** (schedule, targets & last backup timestamp), **AutoSSL (Let's Encrypt)** renewal status, live **Network Bandwidth** (RX/TX since boot), live **MySQL / MariaDB** metrics (Connections, Slow queries, Queries/s, Uptime), **Disk Details** mount usage (`df`), and **Disk Usage by User** (`/home/<user>`)
- **System Services Monitor** (Admin only) — live status badges (Active / Inactive / Failed / Uninstalled) for Apache, Nginx, PHP-FPM, MySQL, MongoDB, Mongo Express, CSF Firewall, ModSecurity, and Lite cPanel itself
- One-click **Restart** button for each service directly from the dashboard (Admin only)
- **Scoped Analytics & Visibility** — regular shared users see traffic and resources restricted to their own domains

### 👥 Multi-User, Hosting Plans & Password Management
- **Role-Based Access Control** — Isolate shared hosting users from the `root`/Admin account; server-wide installers and sensitive controls (Multi-PHP management, PM2 install, MongoDB/Mongo Express setup & credentials, ModSecurity, Firewall, Backups, Terminal, Settings, Host Docker controls) are strictly Admin-only
- **Hosting Plans & `cgroups v2` Limits** — Create and edit custom plans with SQLite-backed resource quotas (`max_domains`, `max_databases`, `max_mongodb`, `max_nextjs`, `max_docker`) and `systemd` `cgroups v2` limits (`cpu_quota_percent`, `memory_max_mb`, `tasks_max`, `io_weight`)
- **Automated Account Provisioning** — Automatically sets up the user's primary `main_domain` as a **PHP/HTML Website**, **Next.js App** (`3000+` reverse proxy), or **Docker App** (`9000+` reverse proxy) rooted at `/home/<user>/public_html`, plus a corresponding jailed SFTP/FTP account and Main Domain Type switching in Manage Users
- **Self-Service & Admin Password Management** — Dedicated **Change Password** page (`/account/password`) and header modal for both shared users and `root` (plus a **Root Account Password** card in Settings and per-user **Reset Password** modal in Manage Users with optional FTP/SFTP sync)
- **Built-in Password Generator** — One-click strong password generator (`window.crypto.getRandomValues`), show/hide visibility toggle, and clipboard copy buttons across Manage Users, FTP Accounts, MySQL Databases, MongoDB, and Account Password forms
- **Complete System Cleanup on Deletion** — Deleting a user removes SQLite records alongside all system artifacts: PM2 processes, isolated PHP-FPM/Next.js/cron `systemd` units & `cgroups` slices, Docker Compose stacks/containers/volumes/images, Apache/Nginx vhosts, SSL certificates, domain logs, MySQL/MariaDB databases & users, MongoDB databases & users, FTP/SFTP virtual accounts & jail symlinks, crontab, running user OS processes, Linux user/group, and `/home/<user>`
- **Resource Enforcement** — Automatically tracks and prevents users from exceeding their allocated plan limits

### 🔐 User Account & Process Isolation *(Admin Managed)*
- **Kernel & Host Hardening (`/admin/isolation`)** — Configures `/etc/sysctl.d/99-lite-cpanel-hardening.conf` (symlink/hardlink protection, `ptrace_scope=1` restricted self-trace, `unprivileged_bpf_disabled=1`, `apparmor_restrict_unprivileged_userns=1`), `/proc` `hidepid=2` (`procview` group), AppArmor MAC profiles (`lite-cpanel-user-php` with `ptrace peer=lite-cpanel-user-php`, `lite-cpanel-user-node`), and shared Node.js runtime exposure outside `/root/.nvm`
- **Sandboxed Per-User Runtimes** — Runs isolated users' PHP-FPM pools, Next.js applications, and cron jobs in dedicated `systemd` units (`User={username}`, `ProtectSystem=strict`, `ProtectHome=tmpfs`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectProc=invisible`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`, `RestrictSUIDSGID=yes`, `Slice=user-{uid}.slice`)
- **Canary-First Live Server Migration & 1-Click Rollback** — Pre-flight read-only readiness audit, per-user vhost snapshot backups, atomic `apache2ctl configtest` / `nginx -t` cutover, Pure-FTPd UID remapping, sequential bulk migration, optional `auto_isolate_new_users` policy, and instant 1-click **Revert** to legacy configs

### 🌐 Domain & SSL Manager
- **Virtual Host Provisioning & Deletion** — Add and delete Apache/Nginx virtual hosts with one click (shared users can manage their own addon domains; `root` can manage server-wide and addon domains)
- **Primary Main Domain Protection** — Protects each shared hosting account's primary `main_domain` from standalone deletion (even for `root`) until the account is deleted from Manage Users
- **Unified SSL & VHost Detection** — Merges Apache `-le-ssl.conf` configs under `Apache SSL` cleanly without duplicate `-le-ssl` rows, alongside Enable/Disable toggles without data loss
- **Smart SSL Generation & Renewal** — Automatically detects which webserver (Apache/Nginx) is serving port 80 to select the right Snap-based Certbot plugin, with `www` DNS pre-verification
- **Per-Domain Log Viewer & Inline Editor** — Tail Apache/Nginx access/error logs and syslog per domain, and edit Nginx, Apache, or `Apache SSL` vhost configs inline (Admin only)
- **Clean Artifact Removal** — Deleting a domain removes Nginx/Apache configs, Let's Encrypt certs, domain logs, its document root (`/home/<owner>/public_html/<domain>` or `/var/www/<domain>`), its DNS zone, and hosting plan tracking

### 🧭 DNS Server & Nameserver Manager (BIND9)
- **Authoritative BIND9 Server (`recursion no`)** — Installs (`bind9`, `bind9utils`, `dnsutils`) via `install_cpanel.sh` or streaming in-panel installer, enforces `named-checkzone` and `named-checkconf` validation before every zone write, and exposes start/stop/restart/reload and Dashboard monitoring
- **Root Nameserver Management (`Admin only`)** — Dedicated **Nameservers (NS)** menu for `root` to configure global `NS1`–`NS4` + glue IPv4s, default server IPv4/IPv6, SOA hostmaster email, default TTL, automatic glue `A` record syncing, bulk **Apply Nameservers to All Zones**, and one-click CSF Port 53 (TCP/UDP) firewall opening
- **Per-User DNS Zone & Record Editor** — Dedicated **DNS Manager** sidebar menu for both `root` and shared hosting users (strictly scoped to each user's own domains) supporting `A`, `AAAA`, `CNAME`, `MX`, `TXT` (RFC 1035 chunking), `NS`, `SRV`, and `CAA` records, SPF/DMARC/CAA/MX quick presets, zone pause/enable, reset to defaults, and live BIND9 zone file preview
- **Automatic Lifecycle Sync** — Automatically initializes DNS zones when users, domains, Next.js apps, or Docker apps are provisioned, and cleanly removes orphaned zones when addon domains, apps, or accounts are deleted

### 🐘 Multi-PHP Manager
- **Multi-Version PHP Support (`7.0`–`8.5`)** — Install, uninstall (non-default, unused versions), and switch between PHP `7.0` through `8.5` (`php*-fpm` & CLI) across **Hybrid** (`Nginx + Apache FPM`), **Nginx** (`FastCGI`), and **Apache** (`proxy_fcgi`) stacks
- **Per-Domain & Bulk PHP Switching** — Switch individual domains or apply a PHP version (or `Inherit System Default`) to multiple domains at once, scoped by ownership for shared users
- **Sury PHP Repository & Isolated APT Pinning** — Automatically configures `packages.sury.org/php` over IPv4-first HTTPS (with GPG verification and manual PGP key import fallback) and enforces APT metapackage + per-series pinning so installing or upgrading a single PHP version (e.g., PHP `7.4` on Ubuntu 24.04) never pulls unwanted versions (`8.4`/`8.5`) or breaks PECL packages (`php*-mongodb`)
- **PHP Version Updater** — Built-in APT policy update checker and streaming `--only-upgrade` updater for single PHP versions or all installed versions at once, preserving FPM service states and CLI `update-alternatives`
- **Extensions & Service Control** — Install PHP extensions (`mysql`, `curl`, `gd`, `mbstring`, `xml`, `zip`, `bcmath`, `intl`, `gmp`, `imagick`, `redis`, `memcached`, `mongodb`, `soap`, `sqlite3`, `pgsql`, `ldap`, `imap`, `opcache`), inspect loaded modules, change the system default PHP version, and start/stop/restart/reload PHP-FPM services
- **PHP INI Editor** — Safely edit core directives (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `max_input_time`, `max_input_vars`, `display_errors`, `date.timezone`) per PHP version and SAPI (`fpm`, `apache2`, `cli`) with validation and automatic service reload
- **Per-User & Global PHP-FPM Slow Log (`/php?tab=slowlog`)** — Enable/disable PHP-FPM slow request tracing (`1s`–`60s`) per isolated user account (`/home/<user>/tmp/php<ver>-fpm-slow.log`) and on global `www.conf` pools (`/var/log/php<ver>-fpm-slow.log`) for both shared users and Admin, complete with an in-panel slow log viewer and clear action

### 🗄️ Database Manager
- Create MySQL/MariaDB databases with a dedicated user and strong password
- **Full MySQL User Management** — Attach new or existing users (auto-prefixed per shared account) with **Read Only** or **Read & Write** grants, modify permissions, detach from databases, delete users, change passwords, and restrict host access (`localhost`, specific IP, or `%`)
- **Large Database Import** — Stream `.sql`, `.sql.gz`, `.gz`, or Zip-Slip-validated `.zip` dumps via browser upload (up to 1 GB with XHR progress) or direct **Server / Home File** selection directly into native `mysql`/`mariadb` CLI in a background worker with live status polling
- **Per-User & Per-Database MySQL Slow Query Logs (`/databases/slow-logs`)** — Dedicated slow query log manager with Admin global MariaDB slow query capture (`log_output = FILE` only) and an automated 1-minute incremental splitter (`run_mysql_slowlog_sync.py`) writing per-database logs into `/home/<user>/tmp/mysql-<db>-slow.log` (or `/var/log/lite-cpanel/mysql_slowlogs/` for admin DBs), with per-DB enable/disable toggles, on-demand Sync & View modal, file download, and Clear controls for both shared users and Admin
- **MySQL Live Queries & Connections (`/databases/live`)** — Dedicated real-time MySQL/MariaDB monitor (`SHOW FULL PROCESSLIST`) with configurable auto-refresh (`2s` / `5s` / `Paused`), connection counts by MySQL user and database, `Hide Sleep` and search filters, full SQL inspector modal, and RBAC-scoped `Kill Query` / `Kill Conn` thread termination
- **Safe delete** — automatically removes the associated MySQL user when a database is deleted (or revokes only the specific grants if the user is shared)
- One-click **phpMyAdmin login** via secure single-sign-on token bridge

### 📁 FTP Manager
- Create and delete Pure-FTPd virtual FTP users (mapped to the user's own UID/GID inside `/home/<user>/...`)
- Change FTP user passwords with built-in strong password generator, visibility toggle, and copy button
- Bind FTP users to specific web root directories with path traversal prevention and SFTP Chroot jail support

### 🍃 MongoDB Manager
- **One-click installer** (Admin only) — installs MongoDB 8.x directly from the official repository
- Create MongoDB databases with a dedicated user and strong password (subject to hosting plan limits)
- Drop databases and automatically clean up associated users
- Change database user passwords from the panel
- **Mongo Express** (Admin-only setup & credential access) — install, start, restart, and access the web-based MongoDB admin UI (`/mongo-express/`) with auto-generated credentials and Apache reverse proxy

### 📂 File Manager
- Browse the server filesystem (admin `/` or user-jailed `/home/<user>`) with home-scoped breadcrumbs and live **Owner : Group** display
- **Professional Code Editor (Ace Editor)** — Syntax highlighting for PHP, JS/TS/JSX/TSX, Python, HTML/Blade, CSS/SCSS, JSON, YAML, SQL, Bash/`.env`, Nginx, Apache/`.htaccess`, INI/Conf, XML/SVG, Markdown, and Dockerfile, with dark/light themes, font size, word wrap, Find & Replace (`Ctrl+F`/`Ctrl+H`), fullscreen toggle, `Ctrl+S` save shortcut, and `<textarea>` fallback
- **Content-Based Text Detection** — Detects text vs. binary files by inspecting file contents (allowing extensionless configs, `.env*`, domain vhost files, and BIND `.db` zone files while blocking binary blobs)
- **Copy, Move & Bulk Delete** — Single-item and multi-select **Copy** and **Move** with an interactive destination folder browser, overwrite toggle, and recursion guards, plus **Bulk Delete**
- **Self-Service Permissions & Ownership Fixer** — Path-aware auto-ownership on uploads/extractions/copies inside `/home/<user>/...`; shared users can fix permissions (`755/644`, `770/660`, `700/600`, or custom 3-digit octal) with automatic account ownership detection (no user/group prompt), while admins can also specify target user/group
- **Upload, Download, Compress & Extract** — Multi-file AJAX upload with progress bar, single-file download, archive creation (`.zip`, `.tar.gz`, `.tar.bz2`, `.tar.xz`), and safe Zip-Slip/Tar-Slip validated extraction
- **Path & Symlink Security** — `os.path.commonpath` boundary checks preventing username prefix collisions, safe symlink unlinking on delete, and forbidden system directory protection (`/proc`, `/sys`, `/dev`, `/run`, `/boot`)

### 🛡️ Firewall (CSF)
- Start, Stop, and Restart ConfigServer Security & Firewall (CSF)
- Allow/Deny IP addresses with a single click
- View and manage temporary allow/deny entries
- Edit the raw `csf.allow`, `csf.deny`, `csf.ignore`, and `csf.conf` files in-browser
- Live port overview

### 🔒 ModSecurity (WAF) *(Admin only)*
- **One-click installer** — installs `libapache2-mod-security2` + OWASP Core Rule Set directly from the panel with a live progress bar
- Switch between **On / Detection-Only / Off** rule engine modes globally
- Toggle ModSecurity per-domain
- Activate rule profiles (OWASP CRS, Comodo WAF, Custom Rules)
- Edit main config, custom rules, and disabled rules list in-browser
- Live audit log viewer with domain filtering

### 🌟 WordPress Manager
- Auto-install WordPress on any configured domain with an optional sub-path and custom document root support
- Live streaming **progress bar** during installation
- Creates a secure, isolated MySQL database and user — credentials stored **only** in `wp-config.php`
- Detect existing and partial/broken WordPress installations
- One-click **Uninstall** — drops the WordPress database/user and removes all WordPress-specific files

### 🚀 Next.js Apps Manager
- **Domain-Derived Setup & Auto Ports** — Creates Nginx/Apache reverse proxies automatically on uniquely allocated ports (`3000+`) using the domain's document root (`/home/<user>/public_html/<domain>` or `/var/www/<domain>`)
- **Plan Limit Enforcement & SSL** — Enforces shared hosting plan `max_nextjs` quotas and supports Let's Encrypt SSL generation/renewal for proxy domains
- **Clean App Deletion** — Stops and deletes matching PM2 processes, removes Nginx/Apache proxies, SSL certs, and logs, releases allocated ports, and removes the app directory (safely preserving `public_html` when attached to a user's `main_domain`)

### ⚡ Process Manager (PM2 & Sandboxed Next.js)
- **Live Process Table** — Real-time monitoring of managed PM2 and isolated `systemd` Next.js services, displaying status (`Online` / `Stopped`), PID/Port, CPU %, memory usage, and uptime, strictly scoped by domain ownership for shared users
- **Process Lifecycle Controls** — One-click `Start`, `Stop`, `Restart`, and `Delete` per application
- **One-Click Build & Launch** — Quick-add dropdown synced with configured Next.js proxies, unprivileged per-user `NPM Install` and `NPM Build` execution, and launch support for `systemd` isolated units, `ecosystem.config.js`, and `package.json`
- **Boot Resurrection & System Node.js Awareness** — Automatically saves PM2 process lists (`pm2 save`), runs `pm2 resurrect` on panel startup, and exposes Node.js outside `/root/.nvm` for isolated users
- **Live Logs Modal** — Inspect stdout/stderr logs (`pm2 logs` or `journalctl`) directly in-browser for rapid debugging
- **Role-Gated Setup & Cleanup** — Restricts global PM2 setup actions to Admin (`root`) users and cleanly removes tenant processes upon Next.js app or user deletion

### 🐳 Docker Manager
- **Container & Compose Control *(Admin only)*** — List, start, stop, restart, remove, launch custom Docker containers, and execute `docker compose` workflows
- **Docker Domain Proxy** — Map domains to backend ports (`9000+`) with Nginx/Apache reverse proxies and SSL management (with plan quota enforcement for shared users)
- **Secure Isolation** — Prevents shared users from accessing host Docker daemon controls while preserving domain proxy management

### 📊 Web Traffic Analytics (GoAccess)
- **Real-time Monitoring** — Integrated GoAccess engine for live parsing of Nginx and Apache access logs
- **Traffic Overview** — Per-domain hits, unique visitors, and bandwidth usage statistics
- **Deep-Dive Reports** — One-click generation of full interactive HTML reports for every domain
- **Automated Log Mapping** — Automatically detects log locations for proxy domains and Next.js applications

### 💻 Web-based Terminal *(Admin only)*
- Fully interactive root shell directly in the browser (via xterm.js) strictly gated to Admin users on both `/terminal` and `/terminal/ws`
- Real-time bi-directional communication over WebSockets (flask-sock)
- **Slick Modern UI** — Custom minimalist scrollbars and improved terminal container styling
- Automatic terminal resizing and window management
- Run interactive console tools like `nano`, `htop`, or `top` natively

### 🕒 Cron Job Manager
- View, add, and delete scheduled tasks directly from the UI with schedule/command injection validation
- **Sandboxed Per-User Cron Isolation** — Isolated shared users run cron jobs via sandboxed per-job `systemd` timers/services (`ProtectHome=tmpfs`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `ProtectProc=invisible`, `cgroups v2` limits, output logged to `~/tmp/cron.log`), while non-isolated users remain scoped to `crontab -u`
- Beginner-friendly dropdown scheduler (Minute, Hour, Day, Month, Weekday)
- **1-Click Let's Encrypt auto-renewal setup** (Admin only)
- Safely parses and preserves existing cron comments and advanced macros

### 🔁 Git CI/CD & Auto-Deploy
- **1-Click & Push-to-Deploy Pipelines** — Connect GitHub/GitLab repositories directly to **Domains** (`composer install` + PHP-FPM/webserver reload), **Next.js Apps** (`npm`/`pnpm`/`yarn` install & build + isolated `systemd`/PM2 reload), and **Docker Apps** *(Admin only)* (`docker compose up -d --build`)
- **Flexible Authentication & SSH Deploy Keys** — Supports Public HTTPS repositories, HTTPS Personal Access Tokens, and auto-generated per-repo `ed25519` SSH Deploy Keys (`0o600` scoped per owner)
- **GitHub & GitLab Push Webhooks** — Dedicated CSRF-exempt `/api/webhook/<token>` endpoint verifying GitHub `X-Hub-Signature-256`/`X-Hub-Signature` HMACs, GitLab `X-Gitlab-Token`, and target branch refs (`refs/heads/<branch>`)
- **Isolated Multi-Tenant Execution** — Strictly confines shared user repos inside `/home/<user>/public_html`, drops privileges to the tenant user's UID/GID during Git/build/post-deploy execution, and reloads per-user `lite-nextjs-*` / `lite-php-fpm-*` services cleanly
- **Quick-Pull & Live Build Terminal** — Trigger instant deployments directly from Domains, Next.js, or Docker action bars and stream build output in an auto-refreshing log modal

### 💾 Backup & Restore Manager
- **4-Tab Backup Workspace** — Cleanly separated **Backup Settings**, **Local Backups**, **Remote FTP / SFTP**, and **S3 / Spaces** tabs for configuring destinations and browsing/restoring archives without clutter
- **Persistent Config & Safe Scheduling** — Stores `backup_config.json` outside the Git repo (`/var/lib/lite-cpanel/backup_config.json`) so panel updates never erase settings, with predefined safe cron interval presets and manual backup triggers
- **Configurable Backup Scope** — Independently toggle **MySQL Databases** (`.sql` dumps) and **Website & Account Files** (`/var/www/<domain>` + `/home/<user>/public_html` `.tar.gz` archives) to run MySQL-only, files-only, or full-stack backups
- **Local, Remote FTP/FTPS/SFTP & S3 Storage** — Retain local `/backup` archives with day-based cleanup rules, upload/browse/restore over **FTP**, **FTPS (TLS)**, or **SFTP (SSH)**, or sync with S3 / DigitalOcean Spaces (`s3_path` prefix + `s3_retention_days` cleanup)
- **Full Restore Engine** — Restore MySQL databases (with optional auto-create DB and foreign-key safety), shared user accounts (preserving `<user>:<user>` ownership), or `/var/www` domains from **Local Backups**, **Remote FTP / SFTP**, **Remote S3 / Spaces**, or **Upload & Restore** archives — with Tar-Slip/symlink validation, Merge vs. Clean Replace modes, optional pre-restore safety snapshots (`/backup/pre-restore/`), direct backup downloads, and an in-panel log viewer

### 🚚 Lite cPanel to Lite cPanel Data Migration *(Admin only)*
- **Direct Server-to-Server SSH Transfer (`/admin/migration`)** — Connect from a new Lite cPanel server to an old Lite cPanel server via SSH (Password, Server Ed25519 Migration Key, or Custom Private Key), scan plans, accounts, home sizes, databases, SSL, and conflicts, and transfer selected accounts or the full server with live progress and streaming logs
- **Complete Account & Service Fidelity** — Transfers hosting plans (`cgroups v2` + quotas), Linux users & shadow password hashes, `/home/<user>` files via `rsync` (with `tar`-over-SSH fallback) and `lchown` ownership fix, Nginx/Apache vhosts (with automatic PHP-FPM version fallback and Next.js/Docker port remapping), Let's Encrypt SSL certs, MySQL/MariaDB dumps + users & grants, MongoDB archives, Pure-FTPd accounts, cron jobs, BIND9 DNS zones (with automatic old-IP -> new-IP `A` record rewriting), Git CI/CD repos & deploy keys, and user isolation state
- **Portable Migration Bundles** — Export selected accounts and server-wide settings into a `.tar.gz` migration archive (`/backup/migrations/`) and preview/import it on any target Lite cPanel server even without direct server-to-server SSH connectivity

### 🔄 Panel Updater
- Built-in updater to seamlessly pull the latest features and bug fixes via Git directly from the UI

### 📦 OS & Package Updates (APT) *(Admin only)*
- **Dashboard Status Card** — Displays whether OS updates are available (total count, pending security patches, and reboot-required alert) with one-click `apt update` refresh and direct link to `/server-updates`
- **Dedicated Live Updater (`/server-updates`)** — Filterable list of all upgradable APT packages (`Security`, `Kernel`, `Runtime`, `System`) with single-package, selected, security-only, or full `apt upgrade` execution streamed live with a progress bar and console log viewer
- **Safe Non-Interactive Upgrades** — Uses `--force-confdef --force-confold` to preserve existing configs, `NEEDRESTART_MODE=l` to prevent dropping the live progress stream, strict package-name validation, APT concurrency locking, and automatic isolated PHP-FPM pool restarts when PHP packages are updated

### ⚙️ Settings *(Admin only)*
- Edit core system configuration files (Apache, Nginx, MariaDB, PHP, FTP, BIND9) directly in-browser with auto-reload on save
- **Root Account Password** — Dedicated card to update the Linux `root` password with current password verification and strong password generation
- **Hostname & Panel HTTPS** — Update system hostname and provision Let's Encrypt HTTPS for the panel
- **System Log Viewer** — tabbed viewer for Apache Error/Access, Nginx Error/Access, Syslog, and MySQL Error logs with auto-scroll and one-click refresh

### 🔐 Security
- **System-user authentication** — PAM-based login using the server's existing Linux user accounts
- **Jailed SFTP (Chroot)** — Secure file transfer isolation for virtual users, preventing access to the root filesystem
- **Private Group Isolation** — Each user operates in a private group, ensuring total data privacy between accounts while maintaining web server compatibility
- **Automatic Security Hardening** — Global protection for `.env` and sensitive dotfiles, plus automatic disabling of directory indexing (Autoindex) across Nginx and Apache
- **Framework Optimization** — Automated permission management (770/660) specifically tuned for Laravel, WordPress, and other modern PHP applications
- **CSRF Protection** on all forms (Flask-WTF)
- **Session-based login** with configurable secret key
- **phpMyAdmin SSO** via secure time-limited token files
- **Credential-free panel** — database passwords for web apps are managed securely, never stored in plaintext shared files
- **File Manager path boundary & archive safety** — `os.path.commonpath` prefix-collision checks, safe symlink handling, Zip-Slip/Tar-Slip validation, and content-based binary detection
- **Account & Kernel Isolation** — `sysctl` hardening, `/proc` `hidepid=2`, AppArmor MAC profiles, `NoNewPrivileges=yes`, `ProtectHome=tmpfs` namespaces, `cgroups v2` plan limits, and admin-locked terminal/Docker daemon controls

---

## Supported Operating Systems

| OS | Version | Status |
|---|---|---|
| **Ubuntu** | 20.04 LTS (Focal) | ✅ Fully Supported |
| **Ubuntu** | 22.04 LTS (Jammy) | ✅ Fully Supported |
| **Ubuntu** | 24.04 LTS (Noble) | ✅ Fully Supported |
| **Ubuntu** | 26.04 LTS (Resolute) | ✅ Fully Supported |
| **Debian** | 11 (Bullseye) | ⚠️ Mostly Compatible |
| **Debian** | 12 (Bookworm) | ⚠️ Mostly Compatible |
| Other Linux | Any | ❌ Not Tested |

> **Note:** The automated stack installer (`install.sh`) is written specifically for Ubuntu/Debian `apt`-based systems. The panel itself (Flask app) will run on any Linux distribution with Python 3.10+.

---

## Stack Options

The automated installer supports three web stack configurations:

| Stack | Web Server | PHP | Use Case |
|---|---|---|---|
| **Hybrid** | Nginx (port 80) + Apache (port 8080) | PHP-FPM | Best of both — Nginx as proxy, Apache for `.htaccess` compatibility |

All stacks include **MariaDB**, **phpMyAdmin**, and optional **MongoDB**.

---

## Installation

### Requirements
- Ubuntu 24.04+ or Debian 11+
- Root or `sudo` access
- Internet connection
- Git

### Quick Install (One-Line with `curl`)

Run as `root` to automatically install `git`, clone the repository into `/opt/Lite-cPanel-Shared`, and launch `install.sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/litecpanel/Lite-cPanel-Shared/main/setup.sh | bash
```

### Step 1 — Clone the repository (Manual)

```bash
git clone https://github.com/litecpanel/Lite-cPanel-Shared.git
cd Lite-cPanel-Shared
```

### Step 2 — Run the stack installer

```bash
chmod +x install.sh && ./install.sh
```

The installer will:
1. Run `scripts/web-stack-installer.sh` (automatically selecting the **Hybrid** Nginx + Apache + PHP-FPM stack)
2. Install required system packages, Pure-FTPd, GoAccess, CSF Firewall, ModSecurity, and Webmin helpers
3. Configure Apache and Nginx with a default virtual host
4. Set up MariaDB and phpMyAdmin with auto-generated credentials
5. Configure the `packages.sury.org/php` repository (IPv4-first with GPG keyring) and pin unversioned PHP metapackages for Multi-PHP Manager isolation
6. Deploy and start the Lite cPanel panel as a systemd service on port **2083**

### Step 3 — Access the panel

Open your browser and navigate to:

```
http://<your-server-ip>:2083
```

Log in with your **root** account or any standard Linux system user (e.g., your SSH username/password). 
Any system account not explicitly assigned to a hosting plan receives **Admin** privileges. From the Admin dashboard, you can create Hosting Plans and provision isolated User accounts.

---

## Manual Panel Setup (without the stack installer)

If you already have a web stack and just want the panel:

```bash
cd cpanel
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Set a persistent secret key (recommended)
echo "FLASK_SECRET_KEY=$(openssl rand -hex 32)" > app/.env

# Run with Gunicorn (production)
gunicorn --worker-class gthread --threads 10 --timeout 3600 --workers 3 --bind 0.0.0.0:2083 app.cpanel:app

# Or for development only
python3 app/cpanel.py
```

---

## Project Structure

```
Lite-cPanel-Shared/
├── setup.sh                    # One-line curl bootstrapper (installs git, clones to /opt, runs install.sh)
├── install.sh                  # Main orchestrator installer (Hybrid stack + panel)
├── RELEASE-NOTE.md             # Chronological release notes and changelog
├── PROJECT_GUIDELINES.md       # Security & coding standards
├── user_isolation_study.md     # User account, process & kernel isolation architecture study
├── scripts/
│   ├── install_cpanel.sh       # Panel dependencies, Sury PHP repo & pins, BIND9 DNS & systemd setup
│   ├── web-stack-installer.sh  # Automated LAMP/LEMP/Hybrid stack & vhost installer
│   ├── lamp-installer.sh       # Legacy LAMP installer script
│   ├── vhost-manager.sh        # Virtual host setup helper
│   └── webmin.sh               # Webmin helper script
├── cpanel/
│   ├── requirements.txt
│   └── app/
│       ├── cpanel.py           # Flask application, WebSocket terminal & blueprint registry
│       ├── auth.py             # PAM authentication & RBAC decorators
│       ├── hosting_mgr.py      # SQLite hosting plans, cgroups quotas, tenant accounts & port allocators
│       ├── isolation_mgr.py    # Kernel hardening, AppArmor, sandboxed PHP-FPM/Next.js/cron & canary migration
│       ├── user_cleanup_mgr.py # Ordered system resource cleanup (PM2, Docker, vhosts, SSL, DNS, DBs, FTP, Linux user)
│       ├── domains_mgr.py      # Virtual host discovery, provisioning & safe deletion
│       ├── dns_mgr.py          # BIND9 authoritative DNS server, root nameservers & per-tenant zone CRUD
│       ├── php_mgr.py          # Multi-PHP (7.0-8.5), Sury APT isolation, updater, extensions & INI editor
│       ├── nextjs_mgr.py       # Next.js Apps Manager (PM2, domain proxy & safe deletion)
│       ├── docker_mgr.py       # Docker container, Compose & domain proxy manager
│       ├── process_mgr.py      # PM2 process & NVM environment management
│       ├── database_mgr.py     # MySQL/MariaDB database & user management
│       ├── mongodb_mgr.py      # MongoDB & Mongo Express management
│       ├── filemanager_mgr.py  # File Manager (browse, edit, copy, move, bulk delete, chmod/chown, upload, compress, extract)
│       ├── ftp_mgr.py          # Pure-FTPd virtual users & symlinked SFTP chroot jails
│       ├── wordpress_mgr.py    # WordPress installer & uninstaller
│       ├── csf_mgr.py          # CSF Firewall management
│       ├── modsec_mgr.py       # ModSecurity WAF installer & rule engine manager
│       ├── security_mgr.py     # Input validation, path safety & DNS verification
│       ├── settings_mgr.py     # Core server config editor & log viewer
│       ├── cron_mgr.py         # Per-user cron job scheduling
│       ├── backup_mgr.py       # Automated Backup Manager (Local, FTP, S3)
│       ├── cicd_mgr.py         # Git CI/CD pipelines, deploy keys & webhook deploys
│       ├── migration_mgr.py    # Lite cPanel to Lite cPanel SSH & bundle migration engine
│       ├── run_backup.py       # Scheduled backup runner
│       ├── run_mysql_slowlog_sync.py # Incremental MariaDB FILE slow log per-DB splitter
│       ├── terminal_mgr.py     # Web-based root terminal via WebSockets
│       ├── updater_mgr.py      # Git-based automated panel updater
│       ├── forms.py            # CSRF-protected generic forms
│       ├── lib/                # Modular Flask blueprints
│       │   ├── routes_admin.py
│       │   ├── routes_auth.py
│       │   ├── routes_cicd.py
│       │   ├── routes_dashboard.py
│       │   ├── routes_databases.py
│       │   ├── routes_docker.py
│       │   ├── routes_domains.py
│       │   ├── routes_dns.py
│       │   ├── routes_filemanager.py
│       │   ├── routes_migration.py
│       │   ├── routes_nextjs.py
│       │   ├── routes_php.py
│       │   ├── routes_system.py
│       │   └── routes_wordpress.py
│       ├── static/
│       │   ├── logo.png        # Lite cPanel logo
│       │   └── favicon.png     # Browser favicon
│       └── templates/          # Jinja2 HTML templates
│           ├── base.html
│           ├── login.html
│           ├── account_password.html
│           ├── dashboard.html
│           ├── traffic.html
│           ├── domains.html
│           ├── dns.html
│           ├── domain_logs.html
│           ├── edit_config.html
│           ├── php.html
│           ├── nextjs.html
│           ├── processes.html
│           ├── docker.html
│           ├── databases.html
│           ├── databases_live.html
│           ├── databases_slowlogs.html
│           ├── mongodb.html
│           ├── filemanager.html
│           ├── ftp.html
│           ├── wordpress.html
│           ├── cron.html
│           ├── backups.html
│           ├── cicd.html
│           ├── firewall.html
│           ├── modsecurity.html
│           ├── terminal.html
│           ├── settings.html
│           ├── admin_plans.html
│           ├── admin_users.html
│           ├── admin_isolation.html
│           └── admin_migration.html
├── screenshot.png
└── README.md
```

---

## Contributing

Contributions are welcome! This project is fully open-source under the GPL-3.0 License.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m "feat: add my feature"`
4. Push to your branch: `git push origin feature/my-feature`
5. Open a Pull Request

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

---

## Roadmap

- [ ] Email server management (Postfix/Dovecot)
- [x] Built-in DNS management (BIND9 authoritative server, Root Nameservers & per-user DNS zones)
- [x] Automated backups (scheduled tar/mysqldump with remote upload)
- [x] Multi-user support with role-based access control & full account resource cleanup
- [x] Multi-PHP Manager (PHP 7.0–8.5, per-domain switching, isolated updater & INI editor)
- [x] Safe per-domain virtual host & Next.js app deletion with main domain protection
- [x] Node.js & Next.js Process Manager (PM2 with NVM & boot resurrection)
- [x] Let's Encrypt auto-renewal via cron
- [x] Docker containerization support
- [x] Web-based terminal (xterm.js integration)
- [x] MongoDB & Mongo Express management
- [x] File Manager with Ace Code Editor, Copy/Move, Bulk Delete & Permissions/Ownership fixer
- [x] User Account & Process Isolation (sandboxed PHP-FPM/Next.js/cron, kernel hardening, AppArmor & `cgroups v2`)
- [x] Lite cPanel to Lite cPanel Data Migration (SSH pull & portable `.tar.gz` bundles)
- [x] Per-User PHP-FPM & MySQL Slow Query Log Managers with CWP-style Admin Dashboard telemetry

---

## License

This project is licensed under the **GNU General Public License v3.0**.  
See the [LICENSE](LICENSE) file for full details.

---

## Author

**Tyson**  
📧 tyson.granger181@gmail.com  
🐙 [github.com/tysonchamp](https://github.com/tysonchamp)
