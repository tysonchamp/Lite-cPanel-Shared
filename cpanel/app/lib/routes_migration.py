"""Admin routes for Lite-cPanel to Lite-cPanel server & account migration."""

import json
import os
import uuid
from flask import (
    Blueprint,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename

from auth import admin_required, login_required
import migration_mgr

migration_bp = Blueprint("migration", __name__)


def _parse_bool(val, default=False):
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _extract_options_from_dict(src):
    return {
        "conflict_mode": "overwrite" if src.get("conflict_mode") == "overwrite" else "skip",
        "rewrite_ip": _parse_bool(src.get("rewrite_ip"), True),
        "new_ip": (src.get("new_ip") or "").strip(),
        "transfer_files": _parse_bool(src.get("transfer_files"), True),
        "exclude_node_modules": _parse_bool(src.get("exclude_node_modules"), False),
        "transfer_mysql": _parse_bool(src.get("transfer_mysql"), True),
        "transfer_mongodb": _parse_bool(src.get("transfer_mongodb"), True),
        "transfer_ssl": _parse_bool(src.get("transfer_ssl"), True),
        "transfer_ftp": _parse_bool(src.get("transfer_ftp"), True),
        "transfer_cron": _parse_bool(src.get("transfer_cron"), True),
        "transfer_dns": _parse_bool(src.get("transfer_dns"), True),
        "transfer_cicd": _parse_bool(src.get("transfer_cicd"), True),
        "preserve_passwords": _parse_bool(src.get("preserve_passwords"), True),
        "preserve_isolation": _parse_bool(src.get("preserve_isolation"), True),
        "include_root_dns": _parse_bool(src.get("include_root_dns"), False),
        "include_dns_settings": _parse_bool(src.get("include_dns_settings"), False),
        "include_isolation_settings": _parse_bool(src.get("include_isolation_settings"), False),
        "include_backup_config": _parse_bool(src.get("include_backup_config"), False),
        "include_csf": _parse_bool(src.get("include_csf"), False),
    }


@migration_bp.route("/admin/migration", methods=["GET"])
@login_required
@admin_required
def admin_migration():
    ok, pub_key, _ = migration_mgr.get_or_create_migration_ssh_key()
    local_inv = migration_mgr.get_local_inventory()
    local_catalog = migration_mgr.get_local_export_catalog()
    bundles = migration_mgr.list_migration_bundles()
    return render_template(
        "admin_migration.html",
        migration_pubkey=pub_key if ok else "",
        local_inv=local_inv,
        local_catalog=local_catalog,
        bundles=bundles,
    )


@migration_bp.route("/admin/migration/ssh-key", methods=["POST"])
@login_required
@admin_required
def migration_ssh_key():
    data = request.get_json(silent=True) or request.form
    regen = _parse_bool(data.get("regenerate"), False)
    ok, pub_key, msg = migration_mgr.get_or_create_migration_ssh_key(regenerate=regen)
    return jsonify({"success": ok, "public_key": pub_key, "message": msg}), (200 if ok else 500)


@migration_bp.route("/admin/migration/scan", methods=["POST"])
@login_required
@admin_required
def migration_scan():
    data = request.get_json(silent=True) or request.form
    ok, scan_data, msg = migration_mgr.scan_remote_server(
        host=data.get("host", ""),
        port=data.get("port", 22),
        ssh_user=data.get("ssh_user", "root"),
        auth_mode=data.get("auth_mode", "password"),
        password=data.get("password", ""),
        private_key=data.get("private_key", ""),
        reset_host_key=_parse_bool(data.get("reset_host_key"), False),
    )
    if not ok:
        return jsonify({"success": False, "message": msg}), 400
    return jsonify({"success": True, "message": msg, "data": scan_data})


@migration_bp.route("/admin/migration/start", methods=["POST"])
@login_required
@admin_required
def migration_start():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Invalid JSON payload."}), 400

    ssh_params = {
        "host": data.get("host", ""),
        "port": data.get("port", 22),
        "ssh_user": data.get("ssh_user", "root"),
        "auth_mode": data.get("auth_mode", "password"),
        "password": data.get("password", ""),
        "private_key": data.get("private_key", ""),
    }
    selection = {
        "users": data.get("users") or [],
        "plans": data.get("plans") or [],
        "admin_domains": data.get("admin_domains") or [],
    }
    options = _extract_options_from_dict(data.get("options") or {})
    reset_host_key = _parse_bool(data.get("reset_host_key"), False)

    ok, job_id, msg = migration_mgr.start_ssh_migration_job(
        ssh_params, selection, options, reset_host_key=reset_host_key
    )
    if not ok:
        return jsonify({"success": False, "message": msg}), 400
    return jsonify({"success": True, "job_id": job_id, "message": msg})


@migration_bp.route("/admin/migration/export-bundle", methods=["POST"])
@login_required
@admin_required
def migration_export_bundle():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Invalid JSON payload."}), 400

    selection = {
        "users": data.get("users") or [],
        "plans": data.get("plans") or [],
        "admin_domains": data.get("admin_domains") or [],
    }
    options = _extract_options_from_dict(data.get("options") or {})
    ok, job_id, msg = migration_mgr.start_bundle_export_job(selection, options)
    if not ok:
        return jsonify({"success": False, "message": msg}), 400
    return jsonify({"success": True, "job_id": job_id, "message": msg})


@migration_bp.route("/admin/migration/inspect-bundle", methods=["POST"])
@login_required
@admin_required
def migration_inspect_bundle():
    filename = (request.form.get("filename") or "").strip()
    if filename:
        bundle_path = migration_mgr.resolve_bundle_path(filename)
        if not bundle_path or not os.path.isfile(bundle_path):
            return jsonify({"success": False, "message": "Selected migration bundle not found."}), 404
        ok, info, msg = migration_mgr.inspect_bundle_manifest(bundle_path)
        return jsonify({"success": ok, "data": info, "message": msg}), (200 if ok else 400)

    upload = request.files.get("bundle_file")
    if not upload or not upload.filename:
        return jsonify({"success": False, "message": "Please select a bundle or upload a .tar.gz file."}), 400

    safe_name = secure_filename(upload.filename)
    if not (safe_name.endswith(".tar.gz") or safe_name.endswith(".tgz")):
        return jsonify({"success": False, "message": "Only .tar.gz or .tgz migration archives are supported."}), 400

    staging_dir = os.path.join(migration_mgr.MIGRATION_DATA_DIR, "tmp_uploads")
    os.makedirs(staging_dir, mode=0o700, exist_ok=True)
    tmp_path = os.path.join(staging_dir, f"inspect_{uuid.uuid4().hex[:8]}_{safe_name}")
    try:
        upload.save(tmp_path)
        ok, info, msg = migration_mgr.inspect_bundle_manifest(tmp_path)
        return jsonify({"success": ok, "data": info, "message": msg}), (200 if ok else 400)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@migration_bp.route("/admin/migration/import-bundle", methods=["POST"])
@login_required
@admin_required
def migration_import_bundle():
    source_type = (request.form.get("source_type") or "local").strip()
    options = _extract_options_from_dict(request.form)

    if source_type == "upload":
        upload = request.files.get("bundle_file")
        if not upload or not upload.filename:
            return jsonify({"success": False, "message": "Please select a .tar.gz migration bundle to upload."}), 400
        safe_name = secure_filename(upload.filename)
        if not (safe_name.endswith(".tar.gz") or safe_name.endswith(".tgz")):
            return jsonify({"success": False, "message": "Only .tar.gz or .tgz migration archives are supported."}), 400
        staging_dir = os.path.join(migration_mgr.MIGRATION_DATA_DIR, "tmp_uploads")
        os.makedirs(staging_dir, mode=0o700, exist_ok=True)
        bundle_path = os.path.join(staging_dir, f"import_{uuid.uuid4().hex[:8]}_{safe_name}")
        upload.save(bundle_path)
        cleanup_source = True
    else:
        filename = (request.form.get("filename") or "").strip()
        bundle_path = migration_mgr.resolve_bundle_path(filename)
        if not bundle_path or not os.path.isfile(bundle_path):
            return jsonify({"success": False, "message": "Selected migration bundle not found."}), 404
        cleanup_source = False

    ok, job_id, msg = migration_mgr.start_bundle_import_job(bundle_path, options, cleanup_source=cleanup_source)
    if not ok:
        if cleanup_source and os.path.exists(bundle_path):
            os.remove(bundle_path)
        return jsonify({"success": False, "message": msg}), 400
    return jsonify({"success": True, "job_id": job_id, "message": msg})


@migration_bp.route("/admin/migration/download/<filename>", methods=["GET"])
@login_required
@admin_required
def migration_download_bundle(filename):
    path = migration_mgr.resolve_bundle_path(filename)
    if not path or not os.path.isfile(path):
        flash("Migration bundle not found.", "danger")
        return redirect(url_for("migration.admin_migration"))
    return send_file(path, as_attachment=True, download_name=os.path.basename(path))


@migration_bp.route("/admin/migration/delete-bundle", methods=["POST"])
@login_required
@admin_required
def migration_delete_bundle():
    filename = (request.form.get("filename") or "").strip()
    ok, msg = migration_mgr.delete_migration_bundle(filename)
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("migration.admin_migration"))


@migration_bp.route("/admin/migration/job-status/<job_id>", methods=["GET"])
@login_required
@admin_required
def migration_job_status(job_id):
    job = migration_mgr.get_job_status(job_id)
    if not job:
        return jsonify({"success": False, "message": "Migration job not found."}), 404
    return jsonify({"success": True, "job": job})


@migration_bp.route("/admin/migration/log", methods=["GET"])
@login_required
@admin_required
def migration_log():
    return jsonify({"success": True, "log": migration_mgr.get_migration_log_tail()})

