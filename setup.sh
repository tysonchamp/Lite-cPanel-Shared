#!/bin/bash
# Bootstrap installer for Lite cPanel (safe for `curl -fsSL ... | sudo bash`).
# Auto-installs git, clones Lite-cPanel-Shared into /opt, and runs install.sh.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

REPO_URL="${REPO_URL:-https://github.com/tysonchamp/Lite-cPanel-Shared.git}"
REPO_BRANCH="${REPO_BRANCH:-main}"
INSTALL_PARENT_DIR="/opt"
INSTALL_DIR="${INSTALL_DIR:-${INSTALL_PARENT_DIR}/Lite-cPanel-Shared}"

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

check_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        log_error "This installer must be run as root. Run: curl -fsSL https://raw.githubusercontent.com/tysonchamp/Lite-cPanel-Shared/main/setup.sh | sudo bash"
        exit 1
    fi
}

check_system() {
    if ! command -v apt-get >/dev/null 2>&1; then
        log_error "apt-get not found. Lite cPanel requires Ubuntu 20.04+ or Debian 11+."
        exit 1
    fi
}

validate_install_dir() {
    if [ -z "$INSTALL_DIR" ] || [ "$INSTALL_DIR" = "/" ] || [ "$INSTALL_DIR" = "$INSTALL_PARENT_DIR" ]; then
        log_error "Invalid INSTALL_DIR: '$INSTALL_DIR'."
        exit 1
    fi
}

install_git() {
    if command -v git >/dev/null 2>&1; then
        log_info "Git is already installed ($(git --version))."
        return 0
    fi

    log_info "Git not found. Installing git..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y git ca-certificates
    log_info "Git installed successfully ($(git --version))."
}

clone_repository() {
    mkdir -p "$INSTALL_PARENT_DIR"

    if [ -d "$INSTALL_DIR/.git" ]; then
        log_warn "Existing repository detected at $INSTALL_DIR. Pulling latest '$REPO_BRANCH'..."
        git -C "$INSTALL_DIR" fetch origin "$REPO_BRANCH"
        git -C "$INSTALL_DIR" checkout "$REPO_BRANCH"
        git -C "$INSTALL_DIR" pull --ff-only origin "$REPO_BRANCH"
    elif [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]; then
        log_error "Target directory '$INSTALL_DIR' already exists and is not a git repository. Move or remove it and re-run."
        exit 1
    else
        log_info "Cloning $REPO_URL (branch: $REPO_BRANCH) into $INSTALL_DIR..."
        git clone --branch "$REPO_BRANCH" "$REPO_URL" "$INSTALL_DIR"
    fi
}

run_installer() {
    local installer_path="$INSTALL_DIR/install.sh"
    if [ ! -f "$installer_path" ]; then
        log_error "Install script not found at '$installer_path'."
        exit 1
    fi

    chmod +x "$installer_path"
    if [ -d "$INSTALL_DIR/scripts" ]; then
        chmod +x "$INSTALL_DIR/scripts/"*.sh 2>/dev/null || true
    fi

    log_info "Running Lite cPanel installer from $INSTALL_DIR..."
    cd "$INSTALL_DIR"
    export DEBIAN_FRONTEND=noninteractive
    bash "$installer_path" "$@" < /dev/null
}

main() {
    echo "======================================"
    echo "    Lite cPanel Remote Bootstrap      "
    echo "======================================"

    check_root
    check_system
    validate_install_dir
    install_git
    clone_repository
    run_installer "$@"
}

main "$@"

