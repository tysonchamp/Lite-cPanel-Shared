#!/usr/bin/env python3
"""
Cron runner for scheduled unattended OS security/kernel updates + optional reboot & notifications.
Invoked by cron configured in os_updates_mgr.save_autoupdate_settings().
"""
import json
import os
import sys
from datetime import datetime

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import os_updates_mgr  # noqa: E402

LOG_FILE = "/var/log/lite-cpanel-autoupdate.log"


def _log(msg):
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    if os.geteuid() == 0:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def main():
    settings = os_updates_mgr.get_autoupdate_settings()
    if not settings.get("enabled"):
        _log("OS auto-update is disabled; exiting.")
        return 0

    _log("Starting scheduled OS security update check...")
    last_upd = {}
    for ev in os_updates_mgr.apt_update_stream_generator():
        last_upd = json.loads(ev)
    if last_upd.get("error"):
        msg = f"OS Auto-Update failed during apt-get update: {last_upd.get('message')}"
        _log(msg)
        os_updates_mgr.send_update_notification("Lite cPanel OS Auto-Update Failed", msg, settings)
        return 1

    counts = last_upd.get("counts") or {}
    mode = "all" if settings.get("include_kernel") else "security"
    target_count = counts.get("total", 0) if mode == "all" else counts.get("security", 0)

    if target_count == 0:
        _log(f"No pending {mode} updates found.")
        if settings.get("auto_reboot") and os_updates_mgr.is_reboot_required():
            now_hour = datetime.now().hour
            if now_hour == int(settings.get("reboot_window_hour", 3)):
                _log("Reboot required inside maintenance window; scheduling reboot.")
                os_updates_mgr.send_update_notification(
                    "Lite cPanel Scheduled Reboot",
                    "Server reboot is being triggered inside the maintenance window for pending kernel/system updates.",
                    settings,
                )
                os_updates_mgr.trigger_server_reboot(delay_seconds=5)
        return 0

    _log(f"Applying {target_count} pending {mode} update(s)...")
    last_upg = {}
    for ev in os_updates_mgr.apt_upgrade_stream_generator(mode=mode):
        last_upg = json.loads(ev)

    ok = bool(last_upg.get("success"))
    summary_msg = last_upg.get("message") or ("Completed." if ok else "Failed.")
    _log(summary_msg)

    reboot_note = ""
    if ok and settings.get("auto_reboot") and os_updates_mgr.is_reboot_required():
        now_hour = datetime.now().hour
        win_hour = int(settings.get("reboot_window_hour", 3))
        if now_hour == win_hour:
            reboot_note = f"\nAuto-reboot scheduled (maintenance window {win_hour:02d}:00)."
            os_updates_mgr.trigger_server_reboot(delay_seconds=10)
        else:
            reboot_note = f"\nReboot required (waiting for maintenance window {win_hour:02d}:00)."

    subject = "Lite cPanel OS Auto-Update Succeeded" if ok else "Lite cPanel OS Auto-Update Failed"
    body = f"Host: {os.uname().nodename}\nMode: {mode}\nResult: {summary_msg}{reboot_note}"
    os_updates_mgr.send_update_notification(subject, body, settings)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

