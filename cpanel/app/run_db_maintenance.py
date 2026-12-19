#!/usr/bin/env python3
"""Cron runner for scheduled MySQL/MariaDB OPTIMIZE/ANALYZE/REPAIR TABLE maintenance."""
import os
import sys
from datetime import datetime

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import db_maintenance_mgr  # noqa: E402


def main():
    cfg = db_maintenance_mgr.get_settings()
    if not cfg.get("enabled"):
        print(f"[{datetime.now()}] DB auto-maintenance disabled.")
        return 0
    ok, summary, _ = db_maintenance_mgr.run_table_maintenance(
        target_db="all",
        do_optimize=bool(cfg.get("do_optimize", True)),
        do_analyze=bool(cfg.get("do_analyze", True)),
        do_repair=bool(cfg.get("do_repair", False)),
    )
    print(f"[{datetime.now()}] {summary}", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

