# How User Isolation Works in Lite cPanel (Plain-English Guide)

If you host multiple websites for different clients or projects on **one VPS**, you want one simple guarantee:

> **If one website or user account gets hacked, the attacker stays trapped inside that one account and cannot read other users' files, crash the server, or take over `root`.**

This guide explains how **User Isolation** works in Lite cPanel using everyday concepts—no deep Linux background required.

---

## 1. The Apartment Building Analogy

Think of your server like a building:

- **Without Isolation (Traditional Shared Setup):** Everyone lives in one big open hall. Websites share the same PHP worker (`www-data`), Next.js apps run under the `root` administrator (`pm2`), everyone can see what programs everyone else is running, and one heavy or hacked site can peek into neighbors' folders or use up 100% of the building's electricity.
- **With Lite cPanel User Isolation:** Every hosting user gets a **locked private apartment**:
  - **Locked Doors (Permissions & Namespaces):** Each user can only see their own files. Other users' home folders look completely empty/non-existent to their running apps.
  - **Dedicated Staff (`systemd` Per-User Services):** Instead of one shared chef (`www-data`) or the building manager (`root`) running everyone's code, each user's PHP, Next.js, and Cron tasks run inside their own unprivileged worker.
  - **Security Guards (Kernel & AppArmor Rules):** Even if a hacker breaks a window inside one website, the guard stops them from touching system secrets (`/etc/shadow`, `/root`, SSL keys, database configs) or peeking at other tenants' processes.
  - **Separate Utility Breakers (`cgroups v2`):** Each Hosting Plan sets a maximum CPU, RAM, disk I/O priority, and process count so one noisy neighbor cannot freeze the whole server.

---

## 2. How Requests Flow (From Visitor to Website)

When someone opens a website hosted on your server, the traffic enters through the public web server (Nginx/Apache running on ports 80/443), which acts like the **building receptionist**, and hands the request off **only** to that user's locked sandbox:

```text
Visitor Browser
      │
      ▼
Nginx / Apache (Public Receptionist)
      │
      ├──► PHP Website (e.g. siteA.com)
      │       └─► Connects to private socket: /run/lite-php/<userA>/php8.3-fpm.sock
      │       └─► Runs strictly inside User A's sandbox (uid = userA)
      │
      └──► Next.js App (e.g. siteB.com)
              └─► Forwards to local port: 127.0.0.1:3001
              └─► Runs strictly inside User B's systemd sandbox (uid = userB)
```

Notice that **User A's website never touches User B's socket, port, files, or memory**.

---

## 3. The 8 Protection Layers Explained Simply

### Layer 1: Private Folders & Invisible Neighbors
- Every shared user lives in `/home/<username>/`, with their website inside `/home/<username>/public_html/` and temporary files in `/home/<username>/tmp/`.
- Folder permissions are locked down so random other users on the server have **zero** access (`0750` on directories, `0700` on `tmp`). Only the user and the receptionist (`www-data`) can pass through `public_html` to serve static files like images and CSS.
- When a user's isolated PHP service, Next.js app, or Cron job runs, Linux activates **`ProtectHome=tmpfs`**—a privacy curtain where `/home` only reveals **that specific user's folder**. Every other user's folder is invisible.

### Layer 2: Dedicated Per-User PHP Workers (Instead of Shared `www-data`)
- **The old risk:** In basic Apache/Nginx setups, *all* PHP websites run as the same `www-data` user. That means a hacked WordPress site under User A could run a PHP script to read `wp-config.php` or `.env` from User B.
- **How Lite cPanel fixes it:**
  - Each isolated user gets their own PHP-FPM service (`lite-php-fpm-<version>-<username>.service`) running strictly as `<username>`.
  - Their private Unix socket lives in `/run/lite-php/<username>/php<version>-fpm.sock` with permissions `user:www-data` (`0660`), so Apache can talk to it while other shared users cannot.
  - PHP's `open_basedir` confines scripts to `/home/<username>`, `/home/<username>/tmp`, and system PHP libraries.
  - Temporary uploads and PHP login sessions go into the user's private `/home/<username>/tmp`, not shared `/tmp`.
  - Optional **Strict PHP** mode disables dangerous command-running PHP functions (`exec`, `shell_exec`, `system`, `proc_open`, `popen`, `passthru`, etc.).

### Layer 3: Sandboxed Next.js Apps (No Longer Running as `root`)
- **The old risk:** Running Next.js apps with PM2 as `root` meant any vulnerability inside a Node.js package or `npm install` script ran with full administrator control over the entire server.
- **How Lite cPanel fixes it:**
  - Node.js is exposed cleanly outside `/root` so regular users can run it without touching `/root`.
  - Each isolated Next.js site runs in its own `systemd` unit (`lite-nextjs-<domain>.service`) as `<username>`, never as `root`.
  - Even clicking **NPM Install**, **Clean Install**, or **NPM Build** in the panel drops privileges to that user before running `npm`.

### Layer 4: Sandboxed Scheduled Tasks (Cron Jobs)
- **The old risk:** Regular system cron jobs can sometimes see shared `/tmp` or poke around system paths.
- **How Lite cPanel fixes it:**
  - For isolated users, scheduled tasks added in **Cron Jobs** do not run under legacy `crontab`. Instead, they run as isolated `systemd` timer + service pairs (`lite-cron-<user>-...`) with the exact same locked filesystem, invisible `/home` curtain, and resource limits, writing output to `/home/<username>/tmp/cron.log`.

### Layer 5: Safe File Uploads & SFTP/FTP (`Pure-FTPd`)
- FTP/SFTP virtual accounts inside `/home/<username>/...` are mapped to that user's own Linux user ID and group ID (`UID`/`GID`) and locked inside their home directory (chrooted), so files uploaded via FTP belong directly to them and cannot reach outside folders.

### Layer 6: Resource Limits Per Hosting Plan (`cgroups v2`)
- Every Hosting Plan includes resource caps enforced by Linux `systemd` slices (`user-<uid>.slice`):
  - **CPU Quota (%):** Maximum CPU share the user's combined processes can use.
  - **Max RAM (MB):** Prevents memory leaks or attacks from consuming server RAM.
  - **Max Tasks / Processes:** Stops "fork bombs" (malicious scripts spawning thousands of processes).
  - **Disk I/O Weight:** Keeps heavy disk activity from slowing down other websites.

### Layer 7: Kernel & AppArmor Security Guardrails
When you click **Apply Host Hardening** on the **User Isolation** page, the server turns on two extra system-wide shields:

1. **Kernel Hardening (`sysctl` & `/proc hidepid=2`):**
   - **Process Hiding (`hidepid=2`):** If User A runs a command to list running processes, they only see their own programs—never User B's or `root`'s processes.
   - **Link & Debugging Locks:** Blocks classic Linux symlink/hardlink tricks (`protected_symlinks`, `protected_hardlinks`), stops users from attaching debuggers (`ptrace_scope=2`) to other programs, and restricts unprivileged kernel features (`unprivileged_bpf_disabled=1`, `apparmor_restrict_unprivileged_userns=1`).
2. **AppArmor Mandatory Access Control (`lite-cpanel-user-php`, `lite-cpanel-user-node`):**
   - Think of AppArmor as a strict checklist attached directly to the PHP and Node.js programs inside the Linux kernel.
   - Even if an app runs under `<username>`, AppArmor explicitly **forbids** it from reading `/etc/shadow` (passwords), `/root/**`, `/var/lib/lite-cpanel/**` (the panel database), `/etc/mysql/**`, or `/etc/letsencrypt/**` (SSL private keys), and forbids `ptrace` or crafting raw internet packets.
   - Inside every `systemd` sandbox, Linux also enforces `NoNewPrivileges=yes`, an empty capability set (`CapabilityBoundingSet=`), `RestrictSUIDSGID=yes`, private `/tmp` (`PrivateTmp=yes`), and no hardware device access (`PrivateDevices=yes`).

### Layer 8: Panel-Only Locks (`Terminal` & `Docker`)
- The **Web Terminal** (`/terminal`) gives a full `root` shell, so access is strictly blocked for shared users—only `root` (`admin`) can open it.
- Host-level **Docker container/compose controls** are also restricted to `admin` (shared users can only map domains to their allocated proxy ports, never control the host Docker daemon, which would allow escaping isolation).

---

## 4. What Happens If a Website Gets Hacked?

| Question | Without Isolation | With Lite cPanel Isolation |
|---|---|---|
| Can the hacker read another customer's `.env` or `wp-config.php`? | Often **Yes** (shared `www-data` or readable folders) | **No** — `ProtectHome=tmpfs` hides other `/home/*` folders and file permissions block access |
| Can the hacker read SSL private keys, MySQL configs, or `/root`? | **Risky / Possible** (especially if Node/PM2 ran as `root`) | **No** — `InaccessiblePaths` + AppArmor `deny` rules block those folders at the kernel level |
| Can the hacker become `root` via a vulnerable app or `setuid` binary? | **Possible** in misconfigured services | **No** — `NoNewPrivileges=yes`, empty capabilities, and `RestrictSUIDSGID=yes` block privilege escalation |
| Can the hacker see what other users or `root` are running? | **Yes** (`ps aux` shows everything) | **No** — `ProtectProc=invisible` + `/proc hidepid=2` hide all other users' processes |
| Can the hacker crash the whole server using 100% CPU/RAM or thousands of processes? | **Yes** | **No** — `user-<uid>.slice` (`cgroups v2`) caps CPU, RAM, Tasks, and I/O per Hosting Plan |

---

## 5. How You Manage It in the Admin Panel

Go to **Server Admin -> User Isolation** (`/admin/isolation`):

1. **Apply Host Hardening (Once per server):** Installs kernel `sysctl` hardening, hides `/proc` processes (`hidepid=2`), loads the AppArmor rules, and prepares shared Node.js access.
2. **Test with One Canary User First:** Pick one test or low-risk account in the table and click **Isolate** (optionally check **Strict PHP** to also block shell-execution PHP functions).
3. **Verify Websites Work:** Check that the canary user's PHP or Next.js sites load properly. If anything needs adjustment, click **Revert** for an instant **1-click rollback** to their saved backup config.
4. **Roll Out & Automate:**
   - Click **Isolate All Remaining Users** to migrate existing accounts one by one with automatic backups.
   - Enable **Auto-isolate newly created shared users** so every new customer is sandboxed from day one.
   - After panel updates, use **Repair Isolated Services** if needed to reload AppArmor profiles and refresh PHP-FPM/Next.js units.

---

## 6. Quick Plain-English Glossary

- **`systemd`:** Ubuntu's built-in service manager that starts, restarts, and puts security locks around background apps.
- **`cgroups v2`:** The Linux kernel's built-in resource limiter (controls CPU %, RAM MB, process count, and disk priority per user).
- **AppArmor:** A Linux security shield that locks down *which exact files and network actions* a program is allowed to touch—even if the program itself is exploited.
- **`/proc` (`hidepid=2`):** A virtual folder showing running programs; `hidepid=2` makes other users' programs invisible.
- **`open_basedir`:** A PHP setting restricting which folders PHP code is allowed to open.
- **SFTP Chroot:** Locks an FTP/SFTP login inside its own folder so the user cannot browse up into system folders.

