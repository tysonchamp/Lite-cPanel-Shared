import grp
import os
import pwd
import re
import shutil
import subprocess
import tarfile
import zipfile


def get_root_dir():
    """Return the validated root directory for the current session user."""
    try:
        from flask import session
        if session.get('role') == 'admin':
            return '/'
        username = (session.get('username') or '').strip()
        if not username or '/' in username or '\\' in username or '\x00' in username or username in ('.', '..'):
            return None
        return os.path.realpath(os.path.abspath(f"/home/{username}"))
    except Exception:
        return None


FORBIDDEN = ['/proc', '/sys', '/dev', '/run', '/boot']


def _is_within(path, base):
    """Return True if path equals or resides inside base."""
    try:
        return os.path.commonpath([path, base]) == base
    except ValueError:
        return False


def _validate_entry_name(name):
    """Validate a single filename or folder name (no slashes, control chars, or dot-links)."""
    if not name or not isinstance(name, str):
        return False
    if '/' in name or '\\' in name or '\x00' in name:
        return False
    if name in ('.', '..'):
        return False
    return True


def _safe_path(path):
    """Resolve and validate path against the current user's allowed root and forbidden system dirs."""
    if not path or not isinstance(path, str) or '\x00' in path:
        return None
    root = get_root_dir()
    if not root:
        return None
    resolved = os.path.realpath(os.path.abspath(path))
    if not _is_within(resolved, root):
        return None
    if root == '/':
        for forbidden in FORBIDDEN:
            if _is_within(resolved, forbidden):
                return None
    return resolved


def infer_home_owner_username(target_path):
    """If target_path is strictly inside /home/<username>/..., return that user's Linux username."""
    if not target_path or not isinstance(target_path, str):
        return None
    abs_path = os.path.abspath(target_path)
    parts = abs_path.split(os.sep)
    # ['', 'home', '<username>', '<child>', ...] -> at least 4 segments so /home/<username> itself is excluded
    if len(parts) < 4 or parts[1] != 'home':
        return None
    candidate = parts[2]
    if not candidate or candidate in ('.', '..'):
        return None
    try:
        pw = pwd.getpwnam(candidate)
        if pw.pw_uid >= 1000 and os.path.abspath(pw.pw_dir) == f"/home/{candidate}":
            return candidate
    except KeyError:
        pass
    return None


def _get_session_uid_gid(target_path=None):
    """Return (uid, gid) for file ownership: session user for non-admins, or inferred /home/<user> for admins."""
    try:
        if os.geteuid() != 0:
            return None
        from flask import session
        role = session.get('role')
        if role != 'admin':
            username = (session.get('username') or '').strip()
            if not username:
                return None
            if target_path and os.path.abspath(target_path) == f"/home/{username}":
                return None
            pw = pwd.getpwnam(username)
            return pw.pw_uid, pw.pw_gid
        if target_path:
            inferred = infer_home_owner_username(target_path)
            if inferred:
                pw = pwd.getpwnam(inferred)
                return pw.pw_uid, pw.pw_gid
        return None
    except Exception:
        return None


def _apply_lchown(target_path, uid, gid, recursive=False):
    """Apply os.lchown to target_path and optionally all descendants without following symlinks."""
    if not target_path:
        return
    try:
        os.lchown(target_path, uid, gid)
    except OSError:
        pass
    if recursive and os.path.isdir(target_path) and not os.path.islink(target_path):
        for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
            for dname in dirnames:
                try:
                    os.lchown(os.path.join(dirpath, dname), uid, gid)
                except OSError:
                    pass
            for fname in filenames:
                try:
                    os.lchown(os.path.join(dirpath, fname), uid, gid)
                except OSError:
                    pass


def _chown_for_session(target_path, recursive=False):
    """Ensure newly created/uploaded/copied/extracted files belong to the appropriate user."""
    ids = _get_session_uid_gid(target_path)
    if not ids or not target_path:
        return
    _apply_lchown(target_path, ids[0], ids[1], recursive=recursive)


def list_dir(path):
    """List directory entries within the allowed root."""
    root = get_root_dir()
    safe = _safe_path(path)
    if not root or not safe or not os.path.isdir(safe):
        return None, "Invalid or inaccessible path."
    try:
        entries = []
        uid_cache = {}
        gid_cache = {}
        for name in sorted(os.listdir(safe)):
            full = os.path.join(safe, name)
            try:
                st = os.lstat(full)
                is_link = os.path.islink(full)
                is_dir = os.path.isdir(full) and not is_link
                if st.st_uid not in uid_cache:
                    try:
                        uid_cache[st.st_uid] = pwd.getpwuid(st.st_uid).pw_name
                    except KeyError:
                        uid_cache[st.st_uid] = str(st.st_uid)
                if st.st_gid not in gid_cache:
                    try:
                        gid_cache[st.st_gid] = grp.getgrgid(st.st_gid).gr_name
                    except KeyError:
                        gid_cache[st.st_gid] = str(st.st_gid)
                entries.append({
                    'name': name,
                    'path': full,
                    'is_dir': is_dir,
                    'is_link': is_link,
                    'size': st.st_size if not is_dir else None,
                    'mtime': st.st_mtime,
                    'perms': oct(st.st_mode)[-3:],
                    'owner': uid_cache[st.st_uid],
                    'group': gid_cache[st.st_gid],
                })
            except Exception:
                continue
        parent = safe if safe == root else os.path.dirname(safe)
        return {'path': safe, 'entries': entries, 'parent': parent, 'root_dir': root}, None
    except PermissionError:
        return None, "Permission denied."


def list_subdirs(path):
    """List subdirectories inside a validated directory for the Copy/Move destination browser."""
    root = get_root_dir()
    safe = _safe_path(path)
    if not root or not safe or not os.path.isdir(safe):
        return None, "Invalid or inaccessible path."
    try:
        dirs = []
        for name in sorted(os.listdir(safe)):
            full = os.path.join(safe, name)
            if os.path.isdir(full) and not os.path.islink(full):
                if _safe_path(full):
                    dirs.append({'name': name, 'path': full})
        parent = safe if safe == root else os.path.dirname(safe)
        return {
            'current_path': safe,
            'parent_path': parent,
            'root_path': root,
            'dirs': dirs,
        }, None
    except PermissionError:
        return None, "Permission denied."


_TEXT_CONTROL_BYTES = frozenset({7, 8, 9, 10, 12, 13, 27})


def _decode_text_if_non_binary(raw):
    """Return decoded text if `raw` bytes look like text, or None if binary."""
    if not raw:
        return ""
    if b'\x00' in raw:
        return None

    try:
        text = raw.decode('utf-8')
        ctrl_count = sum(1 for ch in text if ord(ch) < 32 and ord(ch) not in _TEXT_CONTROL_BYTES)
        if ctrl_count > max(2, int(len(text) * 0.01)):
            return None
        return text
    except UnicodeDecodeError:
        sample = raw[:8192]
        ctrl_count = sum(1 for b in sample if b < 32 and b not in _TEXT_CONTROL_BYTES)
        high_count = sum(1 for b in sample if b >= 128)
        if ctrl_count > max(2, int(len(sample) * 0.02)) or high_count > int(len(sample) * 0.30):
            return None
        return raw.decode('utf-8', errors='replace')


def read_file(path):
    """Read a text/config file for editing using content-based binary detection."""
    safe = _safe_path(path)
    if not safe or not os.path.isfile(safe):
        return None, "File not found."
    if os.path.getsize(safe) > 2 * 1024 * 1024:
        return None, "File too large to edit (>2MB)."
    try:
        with open(safe, 'rb') as f:
            raw = f.read()
    except PermissionError:
        return None, "Permission denied."
    except Exception as e:
        return None, str(e)

    text = _decode_text_if_non_binary(raw)
    if text is None:
        return None, "Binary file — cannot edit."
    return text, None


def write_file(path, content):
    """Save edited file contents safely."""
    safe = _safe_path(path)
    if not safe or os.path.isdir(safe):
        return False, "Invalid path."
    try:
        with open(safe, 'w') as f:
            f.write(content)
        _chown_for_session(safe)
        return True, "File saved."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)


def create_folder(parent, name):
    """Create a new subfolder inside parent."""
    safe_parent = _safe_path(parent)
    if not safe_parent or not os.path.isdir(safe_parent):
        return False, "Invalid path."
    clean_name = (name or '').strip()
    if not _validate_entry_name(clean_name):
        return False, "Invalid folder name."
    target = os.path.join(safe_parent, clean_name)
    if not _safe_path(target):
        return False, "Invalid destination path."
    try:
        os.makedirs(target, exist_ok=True)
        _chown_for_session(target)
        return True, "Folder created."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)


def rename_entry(path, new_name):
    """Rename a file or directory within its parent folder."""
    safe = _safe_path(path)
    root = get_root_dir()
    if not safe or not root or safe == '/' or safe == root:
        return False, "Invalid path."
    clean_name = (new_name or '').strip()
    if not _validate_entry_name(clean_name):
        return False, "Invalid new name."
    dest = os.path.join(os.path.dirname(safe), clean_name)
    if not _safe_path(dest):
        return False, "Invalid destination path."
    if os.path.lexists(dest):
        return False, f"'{clean_name}' already exists."
    try:
        os.rename(safe, dest)
        return True, "Renamed successfully."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)


def delete_entry(path):
    """Delete a file, symlink, or directory within the allowed root."""
    if not path or not isinstance(path, str) or '\x00' in path:
        return False, "Invalid path."
    root = get_root_dir()
    if not root:
        return False, "Invalid path."

    raw_abs = os.path.abspath(path)
    if os.path.islink(raw_abs):
        parent_safe = _safe_path(os.path.dirname(raw_abs))
        if not parent_safe or not _validate_entry_name(os.path.basename(raw_abs)):
            return False, "Invalid path."
        try:
            os.unlink(raw_abs)
            return True, "Deleted successfully."
        except PermissionError:
            return False, "Permission denied."
        except Exception as e:
            return False, str(e)

    safe = _safe_path(path)
    if not safe or safe == '/' or safe == root:
        return False, "Invalid path."
    try:
        if os.path.isdir(safe):
            shutil.rmtree(safe)
        else:
            os.remove(safe)
        return True, "Deleted successfully."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)


def delete_entries(source_dir, names):
    """Bulk delete selected files, symlinks, or folders inside source_dir."""
    safe_src_dir = _safe_path(source_dir)
    if not safe_src_dir or not os.path.isdir(safe_src_dir):
        return False, "Invalid directory."
    if not names:
        return False, "No items selected for deletion."

    deleted = 0
    errors = []
    for name in names:
        if not _validate_entry_name(name):
            errors.append(f"{name}: invalid name")
            continue
        target = os.path.join(safe_src_dir, name)
        ok, msg = delete_entry(target)
        if ok:
            deleted += 1
        else:
            errors.append(f"{name}: {msg}")

    if errors:
        prefix = f"Deleted {deleted} item(s). " if deleted else ""
        return False, prefix + "Errors: " + "; ".join(errors[:5])
    label = "item" if deleted == 1 else "items"
    return True, f"Deleted {deleted} {label} successfully."


def save_upload(parent, file_storage):
    """Save an uploaded file into parent."""
    safe_parent = _safe_path(parent)
    if not safe_parent or not os.path.isdir(safe_parent):
        return False, "Invalid path."
    filename = os.path.basename((file_storage.filename or '').replace('\\', '/'))
    if not _validate_entry_name(filename):
        return False, "Invalid filename."
    dest = os.path.join(safe_parent, filename)
    if not _safe_path(dest):
        return False, "Invalid destination path."
    try:
        file_storage.save(dest)
        _chown_for_session(dest)
        return True, f"'{filename}' uploaded."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)


def _resolve_source_entries(source_dir, names):
    """Validate source_dir and each requested entry name inside it."""
    root = get_root_dir()
    safe_src_dir = _safe_path(source_dir)
    if not root or not safe_src_dir or not os.path.isdir(safe_src_dir):
        return None, None, "Invalid source directory."

    if not names:
        return None, None, "No files or folders selected."

    resolved = []
    for name in names:
        if not _validate_entry_name(name):
            return None, None, f"Invalid item name: {name}"
        raw_item = os.path.join(safe_src_dir, name)
        if os.path.islink(raw_item):
            return None, None, f"Symlinks cannot be transferred: {name}"
        safe_item = _safe_path(raw_item)
        if not safe_item or safe_item == root or not os.path.exists(safe_item):
            return None, None, f"Invalid or missing item: {name}"
        resolved.append((name, safe_item))
    return safe_src_dir, resolved, None


def _transfer_entries(source_dir, names, dest_dir, mode, overwrite=False):
    """Shared implementation for copy_entries and move_entries."""
    safe_src_dir, items, err = _resolve_source_entries(source_dir, names)
    if err:
        return False, err

    safe_dest_dir = _safe_path(dest_dir)
    if not safe_dest_dir or not os.path.isdir(safe_dest_dir):
        return False, "Invalid or inaccessible destination directory."

    if os.path.abspath(safe_src_dir) == os.path.abspath(safe_dest_dir):
        return False, "Source and destination folders are the same."

    # Pre-validate every item before mutating the filesystem so partial states are minimized
    planned = []
    for name, src in items:
        dst = os.path.abspath(os.path.join(safe_dest_dir, name))
        if not _safe_path(dst):
            return False, f"Destination path not allowed for '{name}'."
        if os.path.isdir(src) and _is_within(dst, src):
            return False, f"Cannot {mode} '{name}' into itself or its subdirectory."
        if os.path.lexists(dst) and not overwrite:
            return False, f"'{name}' already exists in destination. Enable overwrite to replace it."
        planned.append((name, src, dst))

    completed = 0
    for name, src, dst in planned:
        try:
            if os.path.lexists(dst):
                if os.path.isdir(dst) and not os.path.islink(dst):
                    shutil.rmtree(dst)
                else:
                    os.remove(dst)

            if mode == 'copy':
                if os.path.isdir(src):
                    shutil.copytree(src, dst, symlinks=False)
                else:
                    shutil.copy2(src, dst)
                _chown_for_session(dst, recursive=True)
            else:
                shutil.move(src, dst)
                _chown_for_session(dst, recursive=True)
            completed += 1
        except PermissionError:
            return False, f"Permission denied while attempting to {mode} '{name}'."
        except Exception as e:
            return False, f"Failed to {mode} '{name}': {str(e)}"

    verb = "Copied" if mode == 'copy' else "Moved"
    label = "item" if completed == 1 else "items"
    return True, f"{verb} {completed} {label} to {safe_dest_dir}."


def copy_entries(source_dir, names, dest_dir, overwrite=False):
    """Copy selected files/folders from source_dir into dest_dir."""
    return _transfer_entries(source_dir, names, dest_dir, mode='copy', overwrite=overwrite)


def move_entries(source_dir, names, dest_dir, overwrite=False):
    """Move selected files/folders from source_dir into dest_dir."""
    return _transfer_entries(source_dir, names, dest_dir, mode='move', overwrite=overwrite)


PERM_PRESETS = {
    'web_standard': (0o755, 0o644),
    'web_group': (0o770, 0o660),
    'private': (0o700, 0o600),
}


def is_www_data_in_group(group_name):
    """Return True if www-data is a member of group_name (private-group web access)."""
    if not group_name:
        return False
    try:
        return 'www-data' in grp.getgrnam(group_name).gr_mem
    except KeyError:
        return False


def _apply_chmod(target_path, dir_mode, file_mode, recursive=False):
    """Apply directory/file octal modes to target_path without following symlinks."""
    if not target_path or os.path.islink(target_path):
        return
    try:
        if os.path.isdir(target_path):
            if dir_mode is not None:
                os.chmod(target_path, dir_mode)
        elif file_mode is not None:
            os.chmod(target_path, file_mode)
    except OSError:
        pass

    if recursive and os.path.isdir(target_path):
        for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
            if dir_mode is not None:
                for dname in dirnames:
                    full_d = os.path.join(dirpath, dname)
                    if not os.path.islink(full_d):
                        try:
                            os.chmod(full_d, dir_mode)
                        except OSError:
                            pass
            if file_mode is not None:
                for fname in filenames:
                    full_f = os.path.join(dirpath, fname)
                    if not os.path.islink(full_f):
                        try:
                            os.chmod(full_f, file_mode)
                        except OSError:
                            pass


def fix_access_entries(
    source_dir,
    names,
    owner=None,
    group=None,
    perm_preset='keep',
    custom_mode=None,
    recursive=True,
    enforce_session_owner=False,
):
    """Fix ownership and/or permissions on selected files or folders."""
    safe_src_dir, items, err = _resolve_source_entries(source_dir, names)
    if err:
        return False, err

    # Resolve target owner/group
    if enforce_session_owner:
        try:
            from flask import session
            session_user = (session.get('username') or '').strip()
        except Exception:
            session_user = ''
        if not session_user:
            return False, "Unable to detect user account."
        owner_clean = session_user
        group_clean = session_user
    else:
        owner_clean = (owner or '').strip()
        if not owner_clean:
            owner_clean = infer_home_owner_username(os.path.join(safe_src_dir, '_')) or ''
        if not owner_clean:
            return False, "Owner username is required."
        group_clean = (group or '').strip()

    try:
        pw = pwd.getpwnam(owner_clean)
    except KeyError:
        return False, f"System user '{owner_clean}' does not exist."

    if group_clean:
        try:
            gr = grp.getgrnam(group_clean)
            gid = gr.gr_gid
            group_label = gr.gr_name
        except KeyError:
            return False, f"System group '{group_clean}' does not exist."
    else:
        gid = pw.pw_gid
        try:
            group_label = grp.getgrgid(gid).gr_name
        except KeyError:
            group_label = str(gid)

    # Resolve permission preset or custom 3-digit octal mode
    dir_mode = None
    file_mode = None
    perm_label = None
    preset = (perm_preset or 'keep').strip()
    if preset == 'keep':
        pass
    elif preset in PERM_PRESETS:
        dir_mode, file_mode = PERM_PRESETS[preset]
        perm_label = f"{oct(dir_mode)[2:]}/{oct(file_mode)[2:]}"
    elif preset == 'custom':
        raw_mode = (custom_mode or '').strip()
        if not re.fullmatch(r'[0-7]{3}', raw_mode):
            return False, "Custom permissions must be a 3-digit octal value (e.g. 755 or 644)."
        mode_val = int(raw_mode, 8)
        dir_mode = mode_val
        file_mode = mode_val
        perm_label = raw_mode
    else:
        return False, "Invalid permission preset."

    for _, src in items:
        _apply_lchown(src, pw.pw_uid, gid, recursive=recursive)
        if dir_mode is not None or file_mode is not None:
            _apply_chmod(src, dir_mode, file_mode, recursive=recursive)

    label = "item" if len(items) == 1 else "items"
    if perm_label:
        return True, f"Updated ownership ({pw.pw_name}:{group_label}) and permissions ({perm_label}) for {len(items)} {label}."
    return True, f"Ownership updated to {pw.pw_name}:{group_label} for {len(items)} {label}."


def chown_entries(source_dir, names, owner, group=None, recursive=True):
    """Change user/group ownership on selected files or directories (admin helper)."""
    return fix_access_entries(
        source_dir,
        names,
        owner=owner,
        group=group,
        perm_preset='keep',
        recursive=recursive,
        enforce_session_owner=False,
    )


def compress_entries(parent, names, archive_name, fmt):
    """Compress selected files/folders into an archive inside parent dir."""
    safe_parent = _safe_path(parent)
    if not safe_parent or not os.path.isdir(safe_parent):
        return False, "Invalid path."

    archive_name = (archive_name or '').strip()
    if not _validate_entry_name(archive_name):
        return False, "Invalid archive name."

    targets = []
    for name in names:
        if not _validate_entry_name(name):
            return False, f"Invalid item name: {name}"
        full = os.path.join(safe_parent, name)
        safe = _safe_path(full)
        if not safe or not os.path.exists(safe):
            return False, f"Invalid or missing: {name}"
        targets.append(name)

    if not targets:
        return False, "No files or folders selected."

    dest = os.path.join(safe_parent, archive_name)

    try:
        if fmt == 'zip':
            if not archive_name.endswith('.zip'):
                dest += '.zip'
            cmd = ['zip', '-r', dest] + targets
        elif fmt == 'tar.gz':
            if not archive_name.endswith('.tar.gz'):
                dest += '.tar.gz'
            cmd = ['tar', '-czf', dest] + targets
        elif fmt == 'tar.bz2':
            if not archive_name.endswith('.tar.bz2'):
                dest += '.tar.bz2'
            cmd = ['tar', '-cjf', dest] + targets
        elif fmt == 'tar.xz':
            if not archive_name.endswith('.tar.xz'):
                dest += '.tar.xz'
            cmd = ['tar', '-cJf', dest] + targets
        else:
            return False, "Unsupported format."

        if not _safe_path(dest):
            return False, "Invalid destination archive path."

        res = subprocess.run(cmd, capture_output=True, text=True, cwd=safe_parent)
        if res.returncode != 0:
            return False, res.stderr.strip() or "Compression failed."
        _chown_for_session(dest)
        return True, f"Archive created: {os.path.basename(dest)}"
    except Exception as e:
        return False, str(e)


def _validate_archive_members(archive_path, extract_to):
    """Verify zip/tar archive members do not escape extract_to via traversal or symlinks."""
    lower = archive_path.lower()
    if lower.endswith('.zip'):
        try:
            with zipfile.ZipFile(archive_path, 'r') as zf:
                for info in zf.infolist():
                    member = info.filename
                    if not member or '\x00' in member or member.startswith(('/', '\\')):
                        return False, f"Unsafe archive path rejected: {member}"
                    is_symlink = ((info.external_attr >> 16) & 0o170000) == 0o120000
                    if is_symlink:
                        return False, f"Symlink entries in zip archives are not allowed: {member}"
                    target = os.path.abspath(os.path.join(extract_to, member))
                    if not _is_within(target, extract_to):
                        return False, f"Archive path traversal rejected: {member}"
            return True, ""
        except zipfile.BadZipFile:
            return False, "Invalid or corrupted zip archive."

    if any(lower.endswith(ext) for ext in ('.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.tar')):
        try:
            with tarfile.open(archive_path, 'r:*') as tf:
                for member in tf.getmembers():
                    mname = member.name
                    if not mname or '\x00' in mname or mname.startswith(('/', '\\')):
                        return False, f"Unsafe archive path rejected: {mname}"
                    if member.issym() or member.islnk():
                        link_base = os.path.dirname(os.path.abspath(os.path.join(extract_to, mname)))
                        link_target = os.path.abspath(os.path.join(link_base, member.linkname))
                        if member.linkname.startswith('/') or not _is_within(link_target, extract_to):
                            return False, f"Unsafe archive link rejected: {mname}"
                    target = os.path.abspath(os.path.join(extract_to, mname))
                    if not _is_within(target, extract_to):
                        return False, f"Archive path traversal rejected: {mname}"
            return True, ""
        except tarfile.TarError:
            return False, "Invalid or corrupted tar archive."

    return True, ""


def decompress_entry(path, dest_dir=None):
    """Extract an archive into dest_dir (defaults to same directory)."""
    safe = _safe_path(path)
    if not safe or not os.path.isfile(safe):
        return False, "File not found."

    extract_to = _safe_path(dest_dir) if dest_dir else os.path.dirname(safe)
    if not extract_to or not os.path.isdir(extract_to):
        return False, "Invalid destination."

    ok_archive, err_archive = _validate_archive_members(safe, extract_to)
    if not ok_archive:
        return False, err_archive

    extracted_top_names = set()
    lower = safe.lower()
    if lower.endswith('.zip'):
        try:
            with zipfile.ZipFile(safe, 'r') as zf:
                for info in zf.infolist():
                    top = info.filename.replace('\\', '/').lstrip('./').split('/', 1)[0]
                    if top:
                        extracted_top_names.add(top)
        except Exception:
            pass
    elif any(lower.endswith(ext) for ext in ('.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.tar')):
        try:
            with tarfile.open(safe, 'r:*') as tf:
                for member in tf.getmembers():
                    top = member.name.lstrip('./').split('/', 1)[0]
                    if top:
                        extracted_top_names.add(top)
        except Exception:
            pass
    else:
        for ext in ('.gz', '.bz2', '.xz'):
            if lower.endswith(ext):
                extracted_top_names.add(os.path.basename(safe)[:-len(ext)])
                break

    name = safe.lower()
    try:
        if name.endswith('.zip'):
            cmd = ['unzip', '-o', safe, '-d', extract_to]
        elif name.endswith('.tar.gz') or name.endswith('.tgz'):
            cmd = ['tar', '--no-same-owner', '-xzf', safe, '-C', extract_to]
        elif name.endswith('.tar.bz2'):
            cmd = ['tar', '--no-same-owner', '-xjf', safe, '-C', extract_to]
        elif name.endswith('.tar.xz'):
            cmd = ['tar', '--no-same-owner', '-xJf', safe, '-C', extract_to]
        elif name.endswith('.tar'):
            cmd = ['tar', '--no-same-owner', '-xf', safe, '-C', extract_to]
        elif name.endswith('.gz'):
            cmd = ['gzip', '-dk', safe]
        elif name.endswith('.bz2'):
            cmd = ['bzip2', '-dk', safe]
        elif name.endswith('.xz'):
            cmd = ['xz', '-dk', safe]
        else:
            return False, "Unsupported archive format."

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            return False, res.stderr.strip() or "Extraction failed."
        if extracted_top_names:
            for top_name in extracted_top_names:
                _chown_for_session(os.path.join(extract_to, top_name), recursive=True)
        else:
            _chown_for_session(extract_to, recursive=True)
        return True, "Extracted successfully."
    except Exception as e:
        return False, str(e)


ARCHIVE_EXTS = ('.zip', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.tar', '.gz', '.bz2', '.xz')


def is_archive(name):
    n = name.lower()
    return any(n.endswith(ext) for ext in ARCHIVE_EXTS)
