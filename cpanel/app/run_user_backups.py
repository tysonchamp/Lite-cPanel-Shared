"""CLI runner for scheduled per-user self-service backups."""

import argparse
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import user_backup_mgr


def main():
    parser = argparse.ArgumentParser(description="Run Lite cPanel per-user self-service backups.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--user', help='Run scheduled backup for a single shared hosting account.')
    group.add_argument('--all-enabled', action='store_true', help='Run backups for all users with schedules enabled.')
    args = parser.parse_args()

    if args.user:
        ok, msg = user_backup_mgr.run_user_backup(args.user, trigger='scheduled')
        print(f"[{args.user}] {'OK' if ok else 'FAIL'}: {msg}")
        sys.exit(0 if ok else 1)

    users = user_backup_mgr.get_enabled_scheduled_users()
    if not users:
        print("No users have scheduled self-service backups enabled.")
        return

    exit_code = 0
    for u in users:
        ok, msg = user_backup_mgr.run_user_backup(u, trigger='scheduled')
        print(f"[{u}] {'OK' if ok else 'FAIL'}: {msg}")
        if not ok:
            exit_code = 1
    sys.exit(exit_code)


if __name__ == '__main__':
    main()

