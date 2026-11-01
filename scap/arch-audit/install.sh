#!/bin/bash
# Install the arch-audit report service, timer and pacman hook on an Arch host
# monitored by PatchMon, then write the first report.
# Run as root from any directory: sudo ./install.sh
set -Eeuo pipefail

readonly E_NOT_ROOT=2
readonly E_NOT_ARCH=3
readonly E_MISSING_FILE=4

src_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly src_dir

require_file() {
    if [[ ! -f "${src_dir}/$1" ]]; then
        echo "missing ${src_dir}/$1" >&2
        exit "${E_MISSING_FILE}"
    fi
}

main() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "run as root" >&2
        exit "${E_NOT_ROOT}"
    fi
    if [[ ! -f /etc/arch-release ]]; then
        echo "this is not an Arch Linux host" >&2
        exit "${E_NOT_ARCH}"
    fi
    local f
    for f in arch-audit-report.sh arch-audit-report.service arch-audit-report.timer pacman-arch-audit.hook; do
        require_file "${f}"
    done

    pacman -S --needed --noconfirm arch-audit
    install -m 0755 "${src_dir}/arch-audit-report.sh" /usr/local/bin/arch-audit-report
    install -m 0644 "${src_dir}/arch-audit-report.service" "${src_dir}/arch-audit-report.timer" /etc/systemd/system/
    install -d -m 0755 /etc/pacman.d/hooks
    install -m 0644 "${src_dir}/pacman-arch-audit.hook" /etc/pacman.d/hooks/zz-arch-audit-report.hook
    systemctl daemon-reload
    systemctl enable --now arch-audit-report.timer
    systemctl start arch-audit-report.service
    echo "arch-audit report written to /var/lib/arch-audit/"
}

main "$@"
