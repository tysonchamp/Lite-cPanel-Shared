# Upcoming Features

A roadmap of planned enhancements and feature ideas for **Lite cPanel**.

> Items below are not yet implemented. Completed features are tracked in [README.md](README.md) and [RELEASE-NOTE.md](RELEASE-NOTE.md).

---

## 1. Security & Access Control
- [ ] **Two-Factor Authentication (2FA / TOTP)** — Authenticator-app 2FA for `admin` and shared user logins, plus one-time recovery codes.
- [x] **Brute-Force Protection, Login Audit Log & IP Restrictions** — Implemented in `/admin/security` (`login_security_mgr.py`): tracks failed/successful logins, auto-bans repeat offenders (with optional CSF sync & Fail2ban auth log), and enforces an optional anti-lockout IP allowlist for Admin / `:2083`.
- [ ] **SSH Key Manager & Per-User SSH Controls** — Upload/manage SSH public keys, toggle shell access per account, and view active SSH sessions.
- [ ] **Admin & User Activity Audit Trail** — Record sensitive actions (user created/deleted, DB dropped, backup restored, `php.ini` updated, server reboot triggered) with actor, IP, and timestamp.

## 2. Web Hosting & Developer Experience
- [ ] **Email Server / Mailboxes (Postfix + Dovecot + Roundcube)** — Mailbox management, forwarders, autoresponders, mail queue viewer, and automatic DKIM/SPF/DMARC records in BIND9 DNS. *(Optionally paired with a lightweight SMTP Relay setup for transactional mail.)*
- [ ] **Per-User PHP INI Editor** — Allow isolated users (and admins) to customize safe directives (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `display_errors`, `date.timezone`) per `lite-php-fpm-<ver>-<user>.service` pool instead of sharing only the global `php.ini`.
- [ ] **Additional Runtimes & Databases** — Redis / Memcached manager, PostgreSQL manager, and Python (FastAPI / Django) + generic Node.js / Express app hosting alongside Next.js.
- [x] **Redirect Manager, Custom Error Pages & Directory Protection** — Implemented at `/domains/rules` (`webrules_mgr.py`, `domain_rules.html`): per-domain 301/302 redirects, custom 403/404/500/502/503 error pages, hotlink protection, and `.htpasswd` basic-auth folders across Nginx, Apache, and Hybrid stacks with config-test rollback.
- [ ] **Staging / Clone Site** — One-click clone of a WordPress or PHP site + database to a staging subdomain (`staging.domain.com`) with push-to-live support.

## 3. Monitoring, Alerts & Reliability
- [ ] **Alert Notifications (Email / Telegram / Slack / Webhook)** — Notifications for high CPU/RAM/disk usage, service crashes (`nginx`, `mariadb`, `lite-php-fpm-*`), expiring SSL certificates, backup status, and pending security OS updates.
- [ ] **Historical Resource Graphs** — Time-series charts (`1h` / `24h` / `7d` / `30d`) for CPU, RAM, disk, network bandwidth, and MySQL QPS/connections instead of only point-in-time metrics.
- [x] **Uptime & SSL Expiry Monitor** — Implemented at `/admin/monitors` (`monitor_mgr.py`, `admin_monitors.html`): checks hosted domains for HTTP status codes, response latency, and days remaining until TLS/Let's Encrypt expiry.
- [x] **Disk Quota Enforcement & Inode Tracking** — Implemented at `/admin/quotas` (`quota_mgr.py`, `admin_quotas.html`) and integrated into the Dashboard **Disk Usage by User** table: kernel `setquota`/`xfs_quota` enforcement when mounted (`usrquota`/`prjquota`), advisory tracking fallback, and per-user inode usage.

## 4. Backups, Billing & Multi-Tenancy
- [x] **Per-User Self-Service Backups** — Implemented at `/my-backups` (`user_backup_mgr.py`, `run_user_backups.py`, `user_backups.html`): shared accounts can trigger, download, upload, and restore backups of only their own `public_html` files and owned MySQL databases with pre-restore safety snapshots; scheduling and retention (default keep latest `1`, auto-clearing the previous backup) are controlled by Admin Backup Settings.
- [ ] **Reseller Accounts & REST API / Webhooks** — Intermediate reseller role (managing assigned users/plans) and token-authenticated REST API for external billing platforms (WHMCS, Blesta, custom automation).
- [x] **Account Suspend / Unsuspend UI & Maintenance Mode** — Implemented on `/admin/users` (`hosting_mgr.set_user_suspended()`) and `/domains/rules?tab=maintenance` (`webrules_mgr.py`): non-destructive suspension (blocks panel/FTP login + 503 suspension page), plus per-domain 503 maintenance mode preserving `/.well-known/acme-challenge/`.
- [x] **Database Auto-Maintenance & Slow Query Digest** — Implemented at `/databases/maintenance` (`db_maintenance_mgr.py`, `run_db_maintenance.py`, `databases_maintenance.html`): scheduled/manual `OPTIMIZE`/`ANALYZE`/`REPAIR TABLE` and normalized top repeated slow-query digest.

## 5. Operational Polish
- [x] **Scheduled Security Auto-Updates & Maintenance Windows** — Implemented on `/server-updates` (`run_os_autoupdate.py` + `os_updates_mgr.py`): unattended security/kernel cron updates, maintenance reboot window, and Telegram/SMTP email summaries.
- [x] **Live Log Streaming & Search** — Implemented at `/admin/logs` (`logs_mgr.py`, `live_logs.html`): real-time tail, search highlighting, level filtering, and download across Nginx, Apache, MySQL, PHP-FPM, Panel logs, and `journalctl` for `lite-php-fpm-*` / `lite-nextjs-*`.
- [x] **Multi-Server / Cluster Mode** — Implemented at `/admin/cluster` (`cluster_mgr.py`, `admin_cluster.html`): fleet health overview, SSH key/password node management, and remote service/APT actions reusing the migration Ed25519 key.
- [x] **Dark Mode & White-Label Branding** — Implemented at `/admin/branding` (`branding_mgr.py`, `admin_branding.html`): Sun/Moon dark mode toggle (zero-flash + `localStorage`), custom panel name, PNG/JPEG/WEBP logo upload, login banner, footer text, and accent color picker.

---

## Suggested Implementation Order
1. **Quick Wins & High Security Value**: 2FA (TOTP), Login Audit Log, Per-User PHP INI Editor, Account Suspend/Unsuspend
2. **Operations & Reliability**: Alert Notifications (Telegram/Email/Webhook), Historical Resource Graphs, Live Log Streaming
3. **Platform Growth**: Per-User Self-Service Backups, REST API / Webhooks, Redis / PostgreSQL managers
4. **Major Additions**: Email Server (or SMTP Relay), Reseller Accounts, Staging/Clone Sites, Multi-Server Mode

