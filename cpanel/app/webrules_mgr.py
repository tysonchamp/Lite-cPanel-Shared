import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import urllib.parse

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_PROD_STATUS_DIR = "/var/www/lite-cpanel-status"

_NGINX_SNIPPETS_DIR = "/etc/nginx/snippets"
_APACHE_RULES_DIR = "/etc/apache2/lite-rules"
_NGINX_MARKER_RE = re.compile(r"^\s*include\s+/etc/nginx/snippets/lite-rules-[^\s;]+;", re.M)
_APACHE_MARKER_RE = re.compile(r"^\s*IncludeOptional\s+/etc/apache2/lite-rules/[^\s]+", re.M)

_SAFE_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/\-]*$")
_SAFE_AUTH_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_SAFE_EXT_RE = re.compile(r"^[a-z0-9]{1,10}$")
_SAFE_HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")

ERROR_CODES = (403, 404, 500, 502, 503)


def _get_data_dir():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return base


def _get_rules_path():
    return os.path.join(_get_data_dir(), "web_rules.json")


def _get_status_pages_dir():
    d = _PROD_STATUS_DIR if os.geteuid() == 0 else os.path.join(_FALLBACK_DATA_DIR, "status_pages")
    os.makedirs(d, mode=0o755, exist_ok=True)
    try:
        os.chmod(d, 0o755)
    except OSError:
        pass
    return d


def _get_htpasswd_dir():
    d = os.path.join(_get_data_dir(), "htpasswd")
    os.makedirs(d, exist_ok=True)
    return d


def _default_domain_rules():
    return {
        "redirects": [],
        "error_pages": {},
        "hotlink": {
            "enabled": False,
            "extensions": "jpg,jpeg,png,gif,webp,svg,ico,mp4,pdf",
            "allowed_domains": [],
            "allow_empty_referer": True,
        },
        "protected_dirs": [],
        "maintenance": {
            "enabled": False,
            "message": "We are currently performing scheduled maintenance. Please check back shortly.",
            "retry_after": 3600,
        },
        "account_suspended": {
            "enabled": False,
            "reason": "This hosting account has been temporarily suspended.",
        },
    }


def _load_all_rules():
    path = _get_rules_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _save_all_rules(data):
    path = _get_rules_path()
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def get_domain_rules(domain):
    d = str(domain or "").strip().lower()
    all_r = _load_all_rules()
    raw = all_r.get(d) or {}
    res = _default_domain_rules()
    if isinstance(raw.get("redirects"), list):
        res["redirects"] = raw["redirects"]
    if isinstance(raw.get("error_pages"), dict):
        res["error_pages"] = raw["error_pages"]
    if isinstance(raw.get("hotlink"), dict):
        res["hotlink"].update(raw["hotlink"])
    if isinstance(raw.get("protected_dirs"), list):
        res["protected_dirs"] = raw["protected_dirs"]
    if isinstance(raw.get("maintenance"), dict):
        res["maintenance"].update(raw["maintenance"])
    if isinstance(raw.get("account_suspended"), dict):
        res["account_suspended"].update(raw["account_suspended"])
    return res


def _save_domain_rules(domain, rules):
    d = str(domain or "").strip().lower()
    all_r = _load_all_rules()
    all_r[d] = rules
    _save_all_rules(all_r)


def _normalize_rel_path(path_str, allow_root=True):
    p = str(path_str or "").strip()
    if not p:
        return None
    if not p.startswith("/"):
        p = "/" + p
    if "\x00" in p or "\n" in p or "\r" in p or ".." in p.split("/") or ";" in p or '"' in p or "'" in p:
        return None
    if not _SAFE_PATH_RE.match(p):
        return None
    if p != "/" and p.endswith("/"):
        p = p.rstrip("/")
    if not allow_root and p == "/":
        return None
    return p


def _validate_target_url(target_str):
    t = str(target_str or "").strip()
    if not t or any(c in t for c in ("\r", "\n", "\x00", ";", '"', "'", " ", "\t")):
        return None
    if t.startswith("/"):
        return t if ".." not in t.split("/") else None
    parsed = urllib.parse.urlparse(t)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return t
    return None


def _hash_htpasswd_password(password):
    """Return an Apache/Nginx-compatible crypt hash (SHA-512) without storing plaintext."""
    if not password or any(c in password for c in ("\n", "\r", "\x00", ":")):
        return None
    salt = secrets.token_urlsafe(12)[:16].replace("-", ".").replace("_", "/")
    setting = f"$6${salt}$"
    try:
        import auth
        hashed = auth._crypt_hash(password, setting)
        if hashed:
            return hashed
    except Exception:
        pass
    # Fallback to htpasswd CLI if present
    if shutil.which("htpasswd"):
        res = subprocess.run(
            ["htpasswd", "-nbB", "u", password],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
        if res.returncode == 0 and ":" in res.stdout:
            return res.stdout.strip().split(":", 1)[1]
    return None


def _get_dir_htpasswd_path(domain, rel_path):
    digest = hashlib.sha256(f"{domain}:{rel_path}".encode("utf-8")).hexdigest()[:12]
    return os.path.join(_get_htpasswd_dir(), f"{domain}-{digest}.htpasswd")


def _write_htpasswd_file(domain, rel_path, users_dict):
    path = _get_dir_htpasswd_path(domain, rel_path)
    if not users_dict:
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass
        return path
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for u, h in sorted(users_dict.items()):
            f.write(f"{u}:{h}\n")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o640)
        if os.geteuid() == 0:
            import grp
            try:
                www_gid = grp.getgrnam("www-data").gr_gid
                os.chown(path, 0, www_gid)
            except KeyError:
                pass
    except OSError:
        pass
    return path


def _sanitize_realm(text):
    cleaned = re.sub(r'[^A-Za-z0-9 _.,!()-]', '', str(text or "Restricted Area")).strip()
    return cleaned[:60] or "Restricted Area"


def _build_nginx_snippet(domain, rules):
    lines = [f"# Managed by Lite cPanel Web Rules for {domain} — DO NOT EDIT MANUALLY", ""]

    # 1. Redirects
    for r in rules.get("redirects", []):
        src = r["source_path"]
        tgt = r["target_url"]
        code = int(r["status_code"])
        suffix = "$is_args$args" if r.get("preserve_query") and "?" not in tgt else ""
        if src == "/":
            lines.append(f"location = / {{ return {code} {tgt}{suffix}; }}")
        else:
            lines.append(f"location = {src} {{ return {code} {tgt}{suffix}; }}")
            lines.append(f"location = {src}/ {{ return {code} {tgt}{suffix}; }}")

    # 2. Custom Error Pages
    for code_str, page_path in sorted((rules.get("error_pages") or {}).items()):
        if page_path:
            lines.append(f"error_page {int(code_str)} {page_path};")

    # 3. Hotlink Protection
    hl = rules.get("hotlink") or {}
    if hl.get("enabled"):
        exts = [e.strip().lower() for e in str(hl.get("extensions") or "").split(",") if _SAFE_EXT_RE.match(e.strip().lower())]
        if exts:
            ext_pat = "|".join(exts)
            refs = []
            if hl.get("allow_empty_referer", True):
                refs.extend(["none", "blocked"])
            refs.append("server_names")
            refs.extend([domain, f"*.{domain}"])
            for ad in hl.get("allowed_domains") or []:
                ad_c = str(ad).strip().lower()
                if _SAFE_HOST_RE.match(ad_c):
                    refs.append(ad_c)
                    if not ad_c.startswith("*."):
                        refs.append(f"*.{ad_c}")
            ref_line = " ".join(dict.fromkeys(refs))
            lines.append(f"location ~* \\.({ext_pat})$ {{")
            lines.append(f"    valid_referers {ref_line};")
            lines.append("    if ($invalid_referer) {")
            lines.append("        return 403;")
            lines.append("    }")
            lines.append("}")

    # 4. Protected Directories (.htpasswd)
    for pd in rules.get("protected_dirs", []):
        users_map = pd.get("users") or {}
        if not users_map:
            continue
        p = pd["path"]
        realm = _sanitize_realm(pd.get("realm"))
        ht_path = _get_dir_htpasswd_path(domain, p)
        lines.append(f"location ^~ {p} {{")
        lines.append(f'    auth_basic "{realm}";')
        lines.append(f"    auth_basic_user_file {ht_path};")
        lines.append("}")

    # 5. Account Suspension / Per-Domain Maintenance Mode (503, ACME exempt)
    susp = rules.get("account_suspended") or {}
    maint = rules.get("maintenance") or {}
    if susp.get("enabled") or maint.get("enabled"):
        status_file = _write_status_page_file(domain, rules)
        lines.append(f"error_page 503 /__lite_status.html;")
        lines.append(f"location = /__lite_status.html {{ internal; alias {status_file}; }}")
        lines.append("location ^~ /.well-known/acme-challenge/ { allow all; }")
        lines.append("location / { return 503; }")

    return "\n".join(lines).strip() + "\n"


def _build_apache_snippet(domain, rules):
    lines = [f"# Managed by Lite cPanel Web Rules for {domain} — DO NOT EDIT MANUALLY", ""]

    # 1. Redirects
    for r in rules.get("redirects", []):
        src = r["source_path"]
        tgt = r["target_url"]
        code = int(r["status_code"])
        esc_src = re.escape(src)
        if src == "/":
            lines.append(f"RedirectMatch {code} ^/$ {tgt}")
        else:
            lines.append(f"RedirectMatch {code} ^{esc_src}/?$ {tgt}")

    # 2. Custom Error Pages
    for code_str, page_path in sorted((rules.get("error_pages") or {}).items()):
        if page_path:
            lines.append(f"ErrorDocument {int(code_str)} {page_path}")

    # 3. Hotlink Protection
    hl = rules.get("hotlink") or {}
    if hl.get("enabled"):
        exts = [e.strip().lower() for e in str(hl.get("extensions") or "").split(",") if _SAFE_EXT_RE.match(e.strip().lower())]
        if exts:
            ext_pat = "|".join(exts)
            lines.append("RewriteEngine On")
            if hl.get("allow_empty_referer", True):
                lines.append("RewriteCond %{HTTP_REFERER} !^$")
            all_allowed = [domain, f"www.{domain}"] + [
                str(ad).strip().lower()
                for ad in (hl.get("allowed_domains") or [])
                if _SAFE_HOST_RE.match(str(ad).strip().lower())
            ]
            for ad in dict.fromkeys(all_allowed):
                lines.append(f"RewriteCond %{{HTTP_REFERER}} !^https?://([^/]+\\.)?{re.escape(ad)}(/|$) [NC]")
            lines.append(f"RewriteRule \\.({ext_pat})$ - [F,NC,L]")

    # 4. Protected Directories (.htpasswd)
    for pd in rules.get("protected_dirs", []):
        users_map = pd.get("users") or {}
        if not users_map:
            continue
        p = pd["path"]
        realm = _sanitize_realm(pd.get("realm"))
        ht_path = _get_dir_htpasswd_path(domain, p)
        lines.append(f'<Location "{p}">')
        lines.append("    AuthType Basic")
        lines.append(f'    AuthName "{realm}"')
        lines.append(f'    AuthUserFile "{ht_path}"')
        lines.append("    Require valid-user")
        lines.append("</Location>")

    # 5. Account Suspension / Per-Domain Maintenance Mode (503, ACME exempt)
    susp = rules.get("account_suspended") or {}
    maint = rules.get("maintenance") or {}
    if susp.get("enabled") or maint.get("enabled"):
        status_file = _write_status_page_file(domain, rules)
        status_dir = os.path.dirname(status_file)
        lines.append("<IfModule mod_proxy.c>")
        lines.append("    ProxyPass /__lite_status.html !")
        lines.append("</IfModule>")
        lines.append(f'Alias /__lite_status.html "{status_file}"')
        lines.append(f'<Directory "{status_dir}">')
        lines.append("    Options -Indexes")
        lines.append("    AllowOverride None")
        lines.append("    Require all granted")
        lines.append("</Directory>")
        lines.append("ErrorDocument 503 /__lite_status.html")
        if maint.get("enabled") and not susp.get("enabled"):
            try:
                ra = max(60, min(86400, int(maint.get("retry_after") or 3600)))
            except (TypeError, ValueError):
                ra = 3600
            lines.append("<IfModule mod_headers.c>")
            lines.append(f'    Header always set Retry-After "{ra}"')
            lines.append("</IfModule>")
        lines.append("RewriteEngine On")
        lines.append("RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/")
        lines.append("RewriteCond %{REQUEST_URI} !^/__lite_status\\.html$")
        lines.append("RewriteRule ^ - [R=503,L]")

    return "\n".join(lines).strip() + "\n"


def _inject_include_if_missing(conf_path, include_line, marker_re, anchor_closing):
    """Safely insert an include directive before the last closing block tag in a vhost file."""
    if not os.path.isfile(conf_path):
        return False
    with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
    if marker_re.search(content):
        return False
    idx = content.rfind(anchor_closing)
    if idx == -1:
        return False
    updated = content[:idx] + f"    {include_line}\n" + content[idx:]
    with open(conf_path, "w", encoding="utf-8") as f:
        f.write(updated)
    return True


def sync_domain_webserver_rules(domain, config_paths=None):
    """Write managed Nginx & Apache rule snippets, test configs, rollback on error, and reload."""
    if os.geteuid() != 0:
        return True, "Rules saved (webserver reload skipped in non-root dev mode)."

    d = str(domain or "").strip().lower()
    if not _SAFE_DOMAIN_RE.match(d):
        return False, "Invalid domain name."

    rules = get_domain_rules(d)
    # Write all .htpasswd files first
    for pd in rules.get("protected_dirs", []):
        _write_htpasswd_file(d, pd["path"], pd.get("users") or {})

    if config_paths is None:
        config_paths = {}
        try:
            from domains_mgr import get_virtual_hosts
            for vh in get_virtual_hosts("admin", None) or []:
                if vh["domain"] == d:
                    config_paths = vh.get("config_paths") or {}
                    break
        except Exception:
            pass

    reloaded = []
    errors = []

    # Nginx
    ng_conf = config_paths.get("Nginx")
    if ng_conf and os.path.isfile(ng_conf):
        os.makedirs(_NGINX_SNIPPETS_DIR, exist_ok=True)
        snip_path = os.path.join(_NGINX_SNIPPETS_DIR, f"lite-rules-{d}.conf")
        old_snip = open(snip_path, "r", encoding="utf-8").read() if os.path.isfile(snip_path) else None
        old_vhost = open(ng_conf, "r", encoding="utf-8").read()

        with open(snip_path, "w", encoding="utf-8") as f:
            f.write(_build_nginx_snippet(d, rules))
        _inject_include_if_missing(ng_conf, f"include {snip_path};", _NGINX_MARKER_RE, "}")

        chk = subprocess.run(["nginx", "-t"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
        if chk.returncode == 0:
            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
            reloaded.append("Nginx")
        else:
            # Rollback immediately
            with open(ng_conf, "w", encoding="utf-8") as f:
                f.write(old_vhost)
            if old_snip is not None:
                with open(snip_path, "w", encoding="utf-8") as f:
                    f.write(old_snip)
            elif os.path.isfile(snip_path):
                os.remove(snip_path)
            errors.append(f"Nginx config test failed (rolled back): {(chk.stderr or chk.stdout).strip()[:200]}")

    # Apache (both HTTP and SSL vhosts if present)
    ap_confs = [
        p for k in ("Apache", "Apache SSL")
        if (p := config_paths.get(k)) and os.path.isfile(p)
    ]
    if ap_confs:
        os.makedirs(_APACHE_RULES_DIR, exist_ok=True)
        snip_path = os.path.join(_APACHE_RULES_DIR, f"{d}.conf")
        old_snip = open(snip_path, "r", encoding="utf-8").read() if os.path.isfile(snip_path) else None
        old_vhosts = {p: open(p, "r", encoding="utf-8").read() for p in ap_confs}

        with open(snip_path, "w", encoding="utf-8") as f:
            f.write(_build_apache_snippet(d, rules))
        for ap_conf in ap_confs:
            _inject_include_if_missing(ap_conf, f"IncludeOptional {snip_path}", _APACHE_MARKER_RE, "</VirtualHost>")

        chk = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
        if chk.returncode == 0:
            subprocess.run(["systemctl", "reload", "apache2"], capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
            reloaded.append("Apache")
        else:
            for ap_conf, old_content in old_vhosts.items():
                with open(ap_conf, "w", encoding="utf-8") as f:
                    f.write(old_content)
            if old_snip is not None:
                with open(snip_path, "w", encoding="utf-8") as f:
                    f.write(old_snip)
            elif os.path.isfile(snip_path):
                os.remove(snip_path)
            errors.append(f"Apache config test failed (rolled back): {(chk.stderr or chk.stdout).strip()[:200]}")

    if errors:
        return False, "; ".join(errors)
    if reloaded:
        return True, f"Rules saved and reloaded on {', '.join(reloaded)}."
    return True, "Rules saved."


# ---- CRUD Operations ----

def add_redirect(domain, source_path, target_url, status_code=301, preserve_query=True):
    src = _normalize_rel_path(source_path, allow_root=True)
    if not src:
        return False, "Invalid source path (e.g., /old-page)."
    tgt = _validate_target_url(target_url)
    if not tgt:
        return False, "Target URL must start with http://, https://, or /."
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        code = 301
    if code not in (301, 302):
        return False, "Redirect status must be 301 or 302."

    rules = get_domain_rules(domain)
    rules["redirects"] = [r for r in rules["redirects"] if r.get("source_path") != src]
    rules["redirects"].append({
        "source_path": src,
        "target_url": tgt,
        "status_code": code,
        "preserve_query": bool(preserve_query),
    })
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)

def _write_status_page_file(domain, rules):
    """Write a safe HTML 503 status page for Maintenance Mode or Account Suspension."""
    import html as _html

    d_dir = _get_status_pages_dir()
    safe_dom = str(domain or "").strip().lower()
    if not _SAFE_DOMAIN_RE.match(safe_dom):
        raise ValueError("Invalid domain name.")
    path = os.path.join(d_dir, f"{safe_dom}.html")
    susp = rules.get("account_suspended") or {}
    maint = rules.get("maintenance") or {}
    if susp.get("enabled"):
        heading = "Account Suspended"
        badge = "503 &middot; Account Suspended"
        color = "#dc2626"
        msg = _html.escape(str(susp.get("reason") or "This hosting account has been temporarily suspended."))
    else:
        heading = "Scheduled Maintenance"
        badge = "503 &middot; Under Maintenance"
        color = "#d97706"
        msg = _html.escape(str(maint.get("message") or "We are currently performing scheduled maintenance. Please check back shortly."))
    dom_esc = _html.escape(str(domain))
    page = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{heading} — {dom_esc}</title>"
        "<style>body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#0f172a;color:#f8fafc;"
        "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;}"
        ".box{max-width:480px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:36px;text-align:center;}"
        f".badge{{display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700;background:{color};color:#fff;margin-bottom:14px;}}"
        "h1{margin:0 0 10px;font-size:24px;}p{color:#cbd5e1;line-height:1.5;margin:0;}</style></head>"
        f"<body><div class='box'><div class='badge'>{badge}</div><h1>{heading}</h1><p>{msg}</p>"
        f"<p style='margin-top:18px;font-size:12px;color:#64748b;'>{dom_esc}</p></div></body></html>"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    return path


def save_maintenance_mode(domain, enabled, message="", retry_after=3600):
    rules = get_domain_rules(domain)
    try:
        ra = max(60, min(86400, int(retry_after or 3600)))
    except (TypeError, ValueError):
        ra = 3600
    msg = str(message or "").strip()[:400] or "We are currently performing scheduled maintenance. Please check back shortly."
    rules["maintenance"] = {"enabled": bool(enabled), "message": msg, "retry_after": ra}
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)


def set_account_suspension_page(domain, enabled, reason=""):
    rules = get_domain_rules(domain)
    clean_reason = str(reason or "").strip()[:240] or "This hosting account has been temporarily suspended."
    rules["account_suspended"] = {"enabled": bool(enabled), "reason": clean_reason}
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)

