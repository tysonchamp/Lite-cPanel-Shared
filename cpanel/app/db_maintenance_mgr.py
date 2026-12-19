import glob
import json
import os
import re
import shutil
import subprocess
from datetime import datetime

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_CONFIG_FILENAME = "db_maintenance.json"
_CRON_MARKER = "# Lite-cPanel DB Auto-Maintenance"

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")

SCHEDULE_PRESETS = {
    "daily_03": ("Daily at 3:00 AM", "0 3 * * *"),
    "weekly_sun_03": ("Weekly (Sunday at 3:00 AM)", "0 3 * * 0"),
    "weekly_sat_04": ("Weekly (Saturday at 4:00 AM)", "0 4 * * 6"),
    "monthly_01_03": ("Monthly (1st at 3:00 AM)", "0 3 1 * *"),
}

_DEFAULT_CFG = {
    "enabled": False,
    "schedule_preset": "weekly_sun_03",
    "do_optimize": True,
    "do_analyze": True,
    "do_repair": False,
    "last_run": "Never",
    "last_summary": "",
}


def _get_cfg_path():
    base = _PROD_DATA_DIR if os.geteuid() == 0 else _FALLBACK_DATA_DIR
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, _CONFIG_FILENAME)


def get_settings():
    cfg = dict(_DEFAULT_CFG)
    path = _get_cfg_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in cfg:
                    if k in data:
                        cfg[k] = data[k]
        except (OSError, ValueError, TypeError):
            pass
    return cfg


def _save_cfg(cfg):
    path = _get_cfg_path()
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _sync_cron(enabled, preset):
    try:
        from cron_mgr import get_raw_crontab, write_raw_crontab
    except Exception:
        return False, "Cron manager unavailable."
    lines = get_raw_crontab()
    filtered = []
    skip_next = False
    for line in lines:
        if line.strip() == _CRON_MARKER:
            skip_next = True
            continue
        if skip_next:
            skip_next = False
            continue
        if "run_db_maintenance.py" in line:
            continue
        filtered.append(line)
    if enabled:
        _, expr = SCHEDULE_PRESETS.get(preset, SCHEDULE_PRESETS["weekly_sun_03"])
        app_dir = os.path.dirname(os.path.abspath(__file__))
        venv_py = os.path.join(os.path.dirname(app_dir), "venv", "bin", "python3")
        py_bin = venv_py if os.path.exists(venv_py) else "python3"
        runner = os.path.join(app_dir, "run_db_maintenance.py")
        filtered.append(_CRON_MARKER)
        filtered.append(f"{expr} {py_bin} {runner} >> /var/log/lite-cpanel-db-maint.log 2>&1")
    ok = write_raw_crontab(filtered)
    return ok, ("Crontab updated." if ok else "Failed to write crontab.")


def save_settings(submitted):
    cfg = get_settings()
    for bk in ("enabled", "do_optimize", "do_analyze", "do_repair"):
        if bk in submitted:
            cfg[bk] = submitted[bk] in (True, 1, "1", "true", "on", "yes")
    preset = str(submitted.get("schedule_preset", cfg["schedule_preset"])).strip()
    if preset not in SCHEDULE_PRESETS:
        return False, "Invalid schedule preset."
    cfg["schedule_preset"] = preset
    _save_cfg(cfg)
    ok_c, msg_c = _sync_cron(cfg["enabled"], cfg["schedule_preset"])
    if not ok_c:
        return True, f"Settings saved, but crontab sync warned: {msg_c}"
    return True, "Database auto-maintenance schedule saved."


def run_table_maintenance(target_db="all", do_optimize=True, do_analyze=True, do_repair=False):
    """Run OPTIMIZE / ANALYZE / REPAIR TABLE safely on one or all user MySQL databases."""
    try:
        from database_mgr import get_databases, get_mysql_connection
    except Exception as e:
        return False, f"Database manager unavailable: {e}", []

    all_dbs = get_databases() or []
    if target_db and target_db != "all":
        if target_db not in all_dbs:
            return False, f"Database '{target_db}' not found.", []
        dbs = [target_db]
    else:
        dbs = list(all_dbs)

    if not dbs:
        return True, "No user databases found.", []

    conn = get_mysql_connection()
    if not conn:
        return False, "Could not connect to MySQL / MariaDB.", []

    results = []
    ok_ops = 0
    err_ops = 0
    try:
        with conn.cursor() as cur:
            for db in dbs:
                if not _SAFE_IDENT_RE.match(db):
                    continue
                cur.execute(
                    "SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE'",
                    (db,),
                )
                tables = cur.fetchall() or []
                for row in tables:
                    tname = row["TABLE_NAME"] if isinstance(row, dict) else row[0]
                    engine = (row["ENGINE"] if isinstance(row, dict) else row[1]) or ""
                    if not _SAFE_IDENT_RE.match(tname):
                        continue
                    fq = f"`{db}`.`{tname}`"
                    ops = []
                    if do_repair:
                        if engine.upper() in ("MYISAM", "ARCHIVE", "CSV"):
                            ops.append(("REPAIR", f"REPAIR TABLE {fq}"))
                        else:
                            results.append({"db": db, "table": tname, "engine": engine, "op": "REPAIR", "status": "skipped", "msg": f"Skipped (engine {engine} does not use REPAIR TABLE)"})
                    if do_optimize:
                        ops.append(("OPTIMIZE", f"OPTIMIZE TABLE {fq}"))
                    if do_analyze:
                        ops.append(("ANALYZE", f"ANALYZE TABLE {fq}"))
                    for op_label, sql in ops:
                        try:
                            cur.execute(sql)
                            out = cur.fetchall() or []
                            msg_text = ""
                            if out:
                                last = out[-1]
                                msg_text = str(last.get("Msg_text") if isinstance(last, dict) else last[-1])
                            results.append({"db": db, "table": tname, "engine": engine, "op": op_label, "status": "ok", "msg": msg_text or "OK"})
                            ok_ops += 1
                        except Exception as e:
                            results.append({"db": db, "table": tname, "engine": engine, "op": op_label, "status": "error", "msg": str(e)[:160]})
                            err_ops += 1
    finally:
        try:
            conn.close()
        except Exception:
            pass

    summary = f"Processed {len(dbs)} database(s): {ok_ops} operation(s) succeeded, {err_ops} error(s)."
    cfg = get_settings()
    cfg["last_run"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cfg["last_summary"] = summary
    _save_cfg(cfg)
    return (err_ops == 0), summary, results


# ---- Slow Query Digest ----

def normalize_sql_fingerprint(sql):
    """Collapse literals and whitespace to group repeated slow queries accurately."""
    s = str(sql or "").strip()
    if not s:
        return ""
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    s = re.sub(r"'(?:\\'|''|[^'])*'", "?", s)
    s = re.sub(r'"(?:\\"|""|[^"])*"', "?", s)
    s = re.sub(r"\b\d+(?:\.\d+)?\b", "?", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:500]


def parse_slow_log_text(raw_text, default_db=""):
    """Parse MySQL/MariaDB slow query log FILE format into individual entries."""
    entries = []
    if not raw_text:
        return entries

    cur_db = default_db
    cur_meta = {}
    sql_lines = []

    def _flush():
        nonlocal cur_meta, sql_lines
        sql_text = "\n".join(sql_lines).strip()
        if sql_text and not sql_text.lower().startswith("use "):
            entries.append({
                "db": cur_meta.get("db") or cur_db or "unknown",
                "query_time": float(cur_meta.get("query_time") or 0.0),
                "lock_time": float(cur_meta.get("lock_time") or 0.0),
                "rows_sent": int(cur_meta.get("rows_sent") or 0),
                "rows_examined": int(cur_meta.get("rows_examined") or 0),
                "sql": sql_text,
            })
        cur_meta = {}
        sql_lines = []

    for raw in raw_text.splitlines():
        line = raw.rstrip()
        if line.startswith("# Time:"):
            _flush()
        elif line.startswith("# User@Host:"):
            _flush()
        elif line.startswith("# Query_time:"):
            m_qt = re.search(r"Query_time:\s*([0-9.]+)", line)
            m_lt = re.search(r"Lock_time:\s*([0-9.]+)", line)
            m_rs = re.search(r"Rows_sent:\s*(\d+)", line)
            m_re = re.search(r"Rows_examined:\s*(\d+)", line)
            if m_qt:
                cur_meta["query_time"] = float(m_qt.group(1))
            if m_lt:
                cur_meta["lock_time"] = float(m_lt.group(1))
            if m_rs:
                cur_meta["rows_sent"] = int(m_rs.group(1))
            if m_re:
                cur_meta["rows_examined"] = int(m_re.group(1))
        elif line.startswith("# Schema:"):
            m_sc = re.search(r"Schema:\s*([^\s]+)", line)
            if m_sc:
                cur_meta["db"] = m_sc.group(1)
                cur_db = m_sc.group(1)
        elif line.startswith("#"):
            continue
        elif line.lower().startswith("use "):
            m_u = re.match(r"use\s+`?([A-Za-z0-9_$-]+)`?\s*;?", line, re.I)
            if m_u:
                cur_db = m_u.group(1)
                cur_meta["db"] = cur_db
        elif line.upper().startswith("SET TIMESTAMP="):
            continue
        elif line.strip():
            sql_lines.append(line)
    _flush()
    return entries


def build_slow_query_digest(max_bytes_per_file=2 * 1024 * 1024, limit=50):
    """Aggregate repeated slow queries across global and per-DB slow log files."""
    files = []
    global_log = "/var/log/mysql/mariadb-slow.log"
    if os.path.isfile(global_log) and not os.path.islink(global_log):
        files.append((global_log, ""))
    else:
        for p in sorted(glob.glob("/home/*/tmp/mysql-*-slow.log")):
            if os.path.islink(p):
                continue
            m = re.search(r"mysql-(.+)-slow\.log$", os.path.basename(p))
            files.append((p, m.group(1) if m else ""))

    agg = {}
    total_events = 0
    total_time = 0.0
    for fpath, def_db in files:
        try:
            size = os.path.getsize(fpath)
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                if size > max_bytes_per_file:
                    f.seek(size - max_bytes_per_file)
                    f.readline()
                text = f.read()
        except OSError:
            continue
        for entry in parse_slow_log_text(text, default_db=def_db):
            fp = normalize_sql_fingerprint(entry["sql"])
            if not fp:
                continue
            key = (entry["db"], fp)
            bucket = agg.get(key)
            if bucket is None:
                bucket = {
                    "db": entry["db"],
                    "fingerprint": fp,
                    "sample_sql": entry["sql"][:800],
                    "count": 0,
                    "total_time": 0.0,
                    "max_time": 0.0,
                    "total_rows_examined": 0,
                    "total_rows_sent": 0,
                }
                agg[key] = bucket
            qt = entry["query_time"]
            bucket["count"] += 1
            bucket["total_time"] += qt
            bucket["max_time"] = max(bucket["max_time"], qt)
            bucket["total_rows_examined"] += entry["rows_examined"]
            bucket["total_rows_sent"] += entry["rows_sent"]
            total_events += 1
            total_time += qt

    digest = list(agg.values())
    for d in digest:
        d["avg_time"] = round(d["total_time"] / d["count"], 3) if d["count"] else 0.0
        d["total_time"] = round(d["total_time"], 3)
        d["max_time"] = round(d["max_time"], 3)
    digest.sort(key=lambda x: (x["total_time"], x["count"]), reverse=True)
    return {
        "files_scanned": len(files),
        "total_events": total_events,
        "total_time_sec": round(total_time, 2),
        "unique_patterns": len(digest),
        "items": digest[:limit],
    }

