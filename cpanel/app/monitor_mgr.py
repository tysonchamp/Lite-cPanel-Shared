import json
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_CACHE_FILENAME = "monitor_status.json"
_SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _get_cache_path():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, _CACHE_FILENAME)


def discover_hosted_domains():
    """Collect unique hosted domains across Apache/Nginx vhosts, Next.js apps, and Docker apps."""
    domains_map = {}

    def _add(domain, kind, owner=""):
        d = str(domain or "").strip().lower()
        if not d or not _SAFE_DOMAIN_RE.match(d):
            return
        if d not in domains_map:
            domains_map[d] = {"domain": d, "type": kind, "owner": owner or ""}

    try:
        from domains_mgr import get_virtual_hosts
        for h in get_virtual_hosts("admin", None) or []:
            _add(h.get("domain"), "Web / PHP", h.get("owner") or "")
    except Exception:
        pass
    try:
        from nextjs_mgr import get_nextjs_apps
        for a in get_nextjs_apps("admin", None) or []:
            _add(a.get("domain"), "Next.js", a.get("owner") or "")
    except Exception:
        pass
    try:
        from docker_mgr import get_docker_apps
        for d in get_docker_apps("admin", None) or []:
            _add(d.get("domain"), "Docker", d.get("owner") or "")
    except Exception:
        pass

    return [domains_map[k] for k in sorted(domains_map.keys())]


def _parse_cert_expiry(not_after_str):
    """Parse OpenSSL / Python ssl `notAfter` date string into UTC datetime."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.strptime(not_after_str.strip(), fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def check_ssl_certificate(domain, timeout=5):
    """Inspect live TLS certificate expiry on port 443, falling back to Let's Encrypt PEM."""
    info = {
        "ssl_ok": False,
        "ssl_status": "missing",  # 'valid' | 'expiring' | 'expired' | 'missing' | 'error'
        "ssl_days_left": None,
        "ssl_expires_at": "",
        "ssl_issuer": "",
        "ssl_source": "",
    }
    if not _SAFE_DOMAIN_RE.match(domain):
        return info

    # 1. Live TLS handshake on port 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter") if cert else None
        if not_after:
            exp_dt = _parse_cert_expiry(not_after)
            if exp_dt:
                days = (exp_dt - datetime.now(timezone.utc)).days
                issuer_parts = dict(x[0] for x in (cert.get("issuer") or ()))
                issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
                info["ssl_days_left"] = days
                info["ssl_expires_at"] = exp_dt.strftime("%Y-%m-%d")
                info["ssl_issuer"] = issuer
                info["ssl_source"] = "live"
                if days < 0:
                    info["ssl_status"] = "expired"
                elif days <= 14:
                    info["ssl_ok"] = True
                    info["ssl_status"] = "expiring"
                else:
                    info["ssl_ok"] = True
                    info["ssl_status"] = "valid"
                return info
    except ssl.SSLCertVerificationError as e:
        info["ssl_status"] = "error"
        info["ssl_issuer"] = f"Verify failed: {str(e)[:60]}"
    except Exception:
        pass

    # 2. Local Let's Encrypt certificate fallback
    cert_path = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
    if os.path.isfile(cert_path):
        try:
            res = subprocess.run(
                ["openssl", "x509", "-in", cert_path, "-noout", "-enddate", "-issuer"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode == 0:
                end_line = ""
                iss_line = ""
                for ln in (res.stdout or "").splitlines():
                    if ln.startswith("notAfter="):
                        end_line = ln.split("=", 1)[1].strip()
                    elif ln.startswith("issuer="):
                        iss_line = ln.split("=", 1)[1].strip()
                exp_dt = _parse_cert_expiry(end_line)
                if exp_dt:
                    days = (exp_dt - datetime.now(timezone.utc)).days
                    info["ssl_days_left"] = days
                    info["ssl_expires_at"] = exp_dt.strftime("%Y-%m-%d")
                    info["ssl_issuer"] = iss_line[:80] or "Let's Encrypt"
                    info["ssl_source"] = "letsencrypt_file"
                    if days < 0:
                        info["ssl_status"] = "expired"
                    elif days <= 14:
                        info["ssl_ok"] = True
                        info["ssl_status"] = "expiring"
                    else:
                        info["ssl_ok"] = True
                        info["ssl_status"] = "valid"
        except Exception:
            pass
    return info


def check_domain_http(domain, timeout=6):
    """Probe HTTPS (then HTTP fallback) returning status code, latency ms, and uptime status."""
    out = {
        "uptime_status": "down",  # 'up' | 'warn' | 'down'
        "http_code": 0,
        "latency_ms": None,
        "url_checked": "",
        "error": "",
    }
    if not _SAFE_DOMAIN_RE.match(domain):
        out["error"] = "Invalid domain"
        return out

    headers = {"User-Agent": "Lite-cPanel-Monitor/1.0"}
    last_err = ""
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        start = time.monotonic()
        try:
            req = urllib.request.Request(url, headers=headers, method="HEAD")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = int(getattr(resp, "status", resp.getcode()))
            latency = int((time.monotonic() - start) * 1000)
            out.update({
                "http_code": code,
                "latency_ms": latency,
                "url_checked": url,
                "uptime_status": "up" if code < 400 else ("warn" if code < 500 else "down"),
                "error": "",
            })
            return out
        except urllib.error.HTTPError as e:
            if e.code == 405:
                try:
                    req_get = urllib.request.Request(url, headers=headers, method="GET")
                    with urllib.request.urlopen(req_get, timeout=timeout) as resp:
                        code = int(getattr(resp, "status", resp.getcode()))
                    latency = int((time.monotonic() - start) * 1000)
                    out.update({
                        "http_code": code,
                        "latency_ms": latency,
                        "url_checked": url,
                        "uptime_status": "up" if code < 400 else ("warn" if code < 500 else "down"),
                        "error": "",
                    })
                    return out
                except urllib.error.HTTPError as e2:
                    e = e2
                except Exception as e2:
                    last_err = str(e2)[:120]
                    continue
            latency = int((time.monotonic() - start) * 1000)
            out.update({
                "http_code": int(e.code),
                "latency_ms": latency,
                "url_checked": url,
                "uptime_status": "warn" if 400 <= e.code < 500 else "down",
                "error": f"HTTP {e.code}",
            })
            return out
        except Exception as e:
            last_err = str(e)[:120]
            continue

    out["error"] = last_err or "Connection failed"
    return out


def check_single_domain(meta):
    dom = meta["domain"] if isinstance(meta, dict) else str(meta)
    kind = meta.get("type", "Web / PHP") if isinstance(meta, dict) else "Web / PHP"
    owner = meta.get("owner", "") if isinstance(meta, dict) else ""
    http_res = check_domain_http(dom)
    ssl_res = check_ssl_certificate(dom)
    return {
        "domain": dom,
        "type": kind,
        "owner": owner,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        **http_res,
        **ssl_res,
    }


def _build_summary(items):
    summary = {
        "total": len(items),
        "up": 0,
        "warn": 0,
        "down": 0,
        "ssl_valid": 0,
        "ssl_expiring": 0,
        "ssl_expired": 0,
        "ssl_missing": 0,
    }
    for it in items:
        st = it.get("uptime_status")
        if st == "up":
            summary["up"] += 1
        elif st == "warn":
            summary["warn"] += 1
        else:
            summary["down"] += 1

        ss = it.get("ssl_status")
        if ss == "valid":
            summary["ssl_valid"] += 1
        elif ss == "expiring":
            summary["ssl_expiring"] += 1
        elif ss == "expired":
            summary["ssl_expired"] += 1
        else:
            summary["ssl_missing"] += 1
    return summary


def load_monitor_cache():
    path = _get_cache_path()
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return None


def _save_monitor_cache(payload):
    try:
        path = _get_cache_path()
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def run_monitor_checks(target_domain=None):
    """Run checks for all hosted domains or one specific domain, updating cache."""
    all_meta = discover_hosted_domains()
    if target_domain:
        td = str(target_domain).strip().lower()
        existing = load_monitor_cache() or {"items": []}
        by_dom = {i["domain"]: i for i in existing.get("items", [])}
        meta = next((m for m in all_meta if m["domain"] == td), {"domain": td, "type": "Web / PHP", "owner": ""})
        by_dom[td] = check_single_domain(meta)
        items = [by_dom[k] for k in sorted(by_dom.keys())]
    else:
        items = [check_single_domain(m) for m in all_meta]

    payload = {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": _build_summary(items),
        "items": items,
    }
    _save_monitor_cache(payload)
    return payload

