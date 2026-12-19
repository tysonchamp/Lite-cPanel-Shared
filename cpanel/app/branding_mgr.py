import json
import os
import re

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_CONFIG_FILENAME = "branding.json"
_LOGO_DIRNAME = "branding"

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_ALLOWED_LOGO_EXTS = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}
_MAX_LOGO_BYTES = 2 * 1024 * 1024  # 2 MB

DEFAULT_BRANDING = {
    "panel_name": "Lite cPanel",
    "login_title": "Welcome Back",
    "login_banner": "Sign in with your hosting account or root credentials",
    "accent_color": "#2563eb",
    "default_theme": "light",  # 'light' | 'dark'
    "footer_text": "© 2026 Lite cPanel",
    "custom_logo_filename": "",
    "custom_logo_mime": "",
    "updated_at": 0,
}


def _get_data_dir():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return base


def _get_config_path():
    return os.path.join(_get_data_dir(), _CONFIG_FILENAME)


def _get_logo_dir():
    d = os.path.join(_get_data_dir(), _LOGO_DIRNAME)
    os.makedirs(d, exist_ok=True)
    return d


def _darken_hex(hex_color, factor=0.82):
    if not _HEX_COLOR_RE.match(hex_color or ""):
        return "#1d4ed8"
    r = max(0, min(255, int(int(hex_color[1:3], 16) * factor)))
    g = max(0, min(255, int(int(hex_color[3:5], 16) * factor)))
    b = max(0, min(255, int(int(hex_color[5:7], 16) * factor)))
    return f"#{r:02x}{g:02x}{b:02x}"


def _hex_to_rgba(hex_color, alpha=0.12):
    if not _HEX_COLOR_RE.match(hex_color or ""):
        return f"rgba(37, 99, 235, {alpha})"
    r = int(hex_color[1:3], 16)
    g = int(hex_color[3:5], 16)
    b = int(hex_color[5:7], 16)
    return f"rgba({r}, {g}, {b}, {alpha})"


def _panel_initials(name):
    words = [w for w in re.split(r"\s+", str(name or "Lite cPanel").strip()) if w]
    if len(words) >= 2:
        return (words[0][0] + words[1][0]).upper()
    if words:
        return words[0][:2].upper()
    return "LC"


def _detect_image_mime(data):
    """Verify actual image magic bytes (PNG, JPEG, WEBP) to prevent spoofed uploads/XSS."""
    if not data or len(data) < 12:
        return None, None
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png", "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return ".jpg", "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    return None, None


def get_branding():
    cfg = dict(DEFAULT_BRANDING)
    path = _get_config_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                for k in cfg:
                    if k in loaded:
                        cfg[k] = loaded[k]
        except (OSError, ValueError, TypeError):
            pass

    if not _HEX_COLOR_RE.match(str(cfg.get("accent_color") or "")):
        cfg["accent_color"] = DEFAULT_BRANDING["accent_color"]
    if cfg.get("default_theme") not in ("light", "dark"):
        cfg["default_theme"] = "light"
    cfg["accent_hover"] = _darken_hex(cfg["accent_color"])
    cfg["accent_soft"] = _hex_to_rgba(cfg["accent_color"], 0.12)
    cfg["accent_ring"] = _hex_to_rgba(cfg["accent_color"], 0.22)
    cfg["initials"] = _panel_initials(cfg.get("panel_name"))

    logo_fn = str(cfg.get("custom_logo_filename") or "").strip()
    logo_path = os.path.join(_get_logo_dir(), os.path.basename(logo_fn)) if logo_fn else ""
    cfg["has_custom_logo"] = bool(logo_fn and os.path.isfile(logo_path))
    return cfg


def get_custom_logo_file():
    cfg = get_branding()
    if not cfg.get("has_custom_logo"):
        return None, None
    fn = os.path.basename(cfg["custom_logo_filename"])
    full_path = os.path.abspath(os.path.join(_get_logo_dir(), fn))
    logo_dir_abs = os.path.abspath(_get_logo_dir())
    if os.path.commonpath([logo_dir_abs, full_path]) != logo_dir_abs:
        return None, None
    if not os.path.isfile(full_path):
        return None, None
    mime = cfg.get("custom_logo_mime") or _ALLOWED_LOGO_EXTS.get(os.path.splitext(fn)[1].lower(), "image/png")
    return full_path, mime


def save_branding(submitted, logo_file=None, remove_logo=False):
    import time

    current = get_branding()
    save_obj = {k: current.get(k, DEFAULT_BRANDING[k]) for k in DEFAULT_BRANDING}

    if "panel_name" in submitted:
        name = str(submitted.get("panel_name") or "").strip()[:60]
        if not name:
            return False, "Panel name cannot be empty."
        save_obj["panel_name"] = name

    if "login_title" in submitted:
        save_obj["login_title"] = str(submitted.get("login_title") or "").strip()[:80] or "Welcome Back"

    if "login_banner" in submitted:
        save_obj["login_banner"] = str(submitted.get("login_banner") or "").strip()[:240]

    if "footer_text" in submitted:
        save_obj["footer_text"] = str(submitted.get("footer_text") or "").strip()[:140]

    if "accent_color" in submitted:
        color = str(submitted.get("accent_color") or "").strip()
        if not _HEX_COLOR_RE.match(color):
            return False, "Accent color must be a valid 6-digit hex code (e.g. #2563eb)."
        save_obj["accent_color"] = color.lower()

    if "default_theme" in submitted:
        theme = str(submitted.get("default_theme") or "light").strip().lower()
        if theme not in ("light", "dark"):
            return False, "Default theme must be 'light' or 'dark'."
        save_obj["default_theme"] = theme

    logo_dir = _get_logo_dir()
    if remove_logo:
        old_fn = os.path.basename(str(save_obj.get("custom_logo_filename") or ""))
        if old_fn:
            old_p = os.path.join(logo_dir, old_fn)
            if os.path.isfile(old_p):
                try:
                    os.remove(old_p)
                except OSError:
                    pass
        save_obj["custom_logo_filename"] = ""
        save_obj["custom_logo_mime"] = ""

    if logo_file is not None and getattr(logo_file, "filename", ""):
        raw = logo_file.read(_MAX_LOGO_BYTES + 1)
        if len(raw) > _MAX_LOGO_BYTES:
            return False, "Logo file must be 2 MB or smaller."
        ext, mime = _detect_image_mime(raw)
        if not ext or not mime:
            return False, "Logo must be a valid PNG, JPEG, or WEBP image (SVG is disallowed for security)."
        # Remove previous custom logo if extension changed
        old_fn = os.path.basename(str(save_obj.get("custom_logo_filename") or ""))
        if old_fn:
            old_p = os.path.join(logo_dir, old_fn)
            if os.path.isfile(old_p):
                try:
                    os.remove(old_p)
                except OSError:
                    pass
        new_fn = f"custom_logo{ext}"
        new_path = os.path.join(logo_dir, new_fn)
        with open(new_path, "wb") as f:
            f.write(raw)
        try:
            os.chmod(new_path, 0o644)
        except OSError:
            pass
        save_obj["custom_logo_filename"] = new_fn
        save_obj["custom_logo_mime"] = mime

    save_obj["updated_at"] = int(time.time())
    cfg_path = _get_config_path()
    tmp_path = f"{cfg_path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(save_obj, f, indent=2)
    os.replace(tmp_path, cfg_path)
    try:
        os.chmod(cfg_path, 0o644)
    except OSError:
        pass
    return True, "White-label branding & theme settings saved."

