"""Periodic runner invoked by cron to split MariaDB/MySQL FILE slow logs per database."""

import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import database_mgr  # noqa: E402


def main():
    try:
        database_mgr.sync_mysql_slow_logs()
    except Exception as exc:
        print(f"MySQL slow log sync error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

