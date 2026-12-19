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

    # Apache
    ap_conf = config_paths.get("Apache")
    if ap_conf and os.path.isfile(ap_conf):
        os.makedirs(_APACHE_RULES_DIR, exist_ok=True)
        snip_path = os.path.join(_APACHE_RULES_DIR, f"{d}.conf")
        old_snip = open(snip_path, "r", encoding="utf-8").read() if os.path.isfile(snip_path) else None
        old_vhost = open(ap_conf, "r", encoding="utf-8").read()

        with open(snip_path, "w", encoding="utf-8") as f:
            f.write(_build_apache_snippet(d, rules))
        _inject_include_if_missing(ap_conf, f"IncludeOptional {snip_path}", _APACHE_MARKER_RE, "</VirtualHost>")

        chk = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
        if chk.returncode == 0:
            subprocess.run(["systemctl", "reload", "apache2"], capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
            reloaded.append("Apache")
        else:
            with open(ap_conf, "w", encoding="utf-8") as f:
                f.write(old_vhost)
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


def delete_redirect(domain, source_path):
    src = _normalize_rel_path(source_path, allow_root=True)
    rules = get_domain_rules(domain)
    before = len(rules["redirects"])
    rules["redirects"] = [r for r in rules["redirects"] if r.get("source_path") != src]
    if len(rules["redirects"]) == before:
        return False, "Redirect rule not found."
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)


def save_error_pages(domain, submitted):
    rules = get_domain_rules(domain)
    new_map = {}
    for code in ERROR_CODES:
        key = f"error_{code}"
        raw_val = str(submitted.get(key) or "").strip()
        if not raw_val:
            continue
        norm = _normalize_rel_path(raw_val, allow_root=False)
        if not norm:
            return False, f"Invalid path for HTTP {code} error page (use e.g. /errors/{code}.html)."
        new_map[str(code)] = norm
    rules["error_pages"] = new_map
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)


def save_hotlink_protection(domain, enabled, extensions, allowed_domains_raw, allow_empty_referer=True):
    exts = []
    for tok in str(extensions or "").split(","):
        e = tok.strip().lower().lstrip(".")
        if e and _SAFE_EXT_RE.match(e) and e not in exts:
            exts.append(e)
    if enabled and not exts:
        return False, "Specify at least one file extension (e.g., jpg,png,webp)."

    allowed = []
    for tok in re.split(r"[\s,;]+", str(allowed_domains_raw or "")):
        h = tok.strip().lower()
        if h and _SAFE_HOST_RE.match(h) and h not in allowed:
            allowed.append(h)

    rules = get_domain_rules(domain)
    rules["hotlink"] = {
        "enabled": bool(enabled),
        "extensions": ",".join(exts),
        "allowed_domains": allowed,
        "allow_empty_referer": bool(allow_empty_referer),
    }
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)


def add_protected_dir_user(domain, rel_path, realm, auth_user, auth_password):
    norm_path = _normalize_rel_path(rel_path, allow_root=True)
    if not norm_path:
        return False, "Invalid folder path (e.g., /admin or /staging)."
    u = str(auth_user or "").strip()
    if not _SAFE_AUTH_USER_RE.match(u):
        return False, "Invalid basic-auth username (letters, numbers, ., _, - only)."
    if not auth_password or len(auth_password) < 4:
        return False, "Password must be at least 4 characters."
    pw_hash = _hash_htpasswd_password(auth_password)
    if not pw_hash:
        return False, "Failed to hash password for .htpasswd."

    rules = get_domain_rules(domain)
    target = next((pd for pd in rules["protected_dirs"] if pd.get("path") == norm_path), None)
    if target is None:
        target = {"path": norm_path, "realm": _sanitize_realm(realm), "users": {}}
        rules["protected_dirs"].append(target)
    else:
        target["realm"] = _sanitize_realm(realm or target.get("realm"))
    target.setdefault("users", {})[u] = pw_hash
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)


def remove_protected_dir_user(domain, rel_path, auth_user=None):
    norm_path = _normalize_rel_path(rel_path, allow_root=True)
    rules = get_domain_rules(domain)
    if auth_user:
        for pd in list(rules["protected_dirs"]):
            if pd.get("path") == norm_path:
                (pd.get("users") or {}).pop(auth_user, None)
                if not pd.get("users"):
                    rules["protected_dirs"].remove(pd)
                    _write_htpasswd_file(domain, norm_path, {})
                break
    else:
        rules["protected_dirs"] = [pd for pd in rules["protected_dirs"] if pd.get("path") != norm_path]
        _write_htpasswd_file(domain, norm_path, {})
    _save_domain_rules(domain, rules)
    return sync_domain_webserver_rules(domain)

