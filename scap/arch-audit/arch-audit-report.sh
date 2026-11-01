#!/bin/bash
# Write arch-audit results where the PatchMon OpenSCAP content can read them.
#   report.txt      every vulnerable installed package
#   upgradable.txt  only packages that already have a fixed version
# Format per line: package|severity|type|fixed-version
# Files are replaced only when arch-audit succeeds, so a network failure
# leaves the previous report in place.
set -Eeuo pipefail

readonly E_NO_ARCH_AUDIT=2
readonly E_AUDIT_FAILED=3
readonly OUT_DIR="${ARCH_AUDIT_OUT_DIR:-/var/lib/arch-audit}"
readonly FORMAT='%n|%s|%t|%v'

tmp_dir=""

cleanup() {
    if [[ -n "${tmp_dir}" ]]; then
        rm -rf -- "${tmp_dir}"
    fi
}

write_report() {
    local name="$1"
    shift
    local file="${tmp_dir}/${name}"
    printf '# arch-audit report %s\n' "$(date --utc +%Y-%m-%dT%H:%M:%SZ)" > "${file}"
    if ! arch-audit --color never --format "${FORMAT}" "$@" >> "${file}"; then
        echo "arch-audit failed while writing ${name}; keeping the previous report" >&2
        exit "${E_AUDIT_FAILED}"
    fi
}

main() {
    if ! command -v arch-audit > /dev/null; then
        echo "arch-audit is not installed (pacman -S arch-audit)" >&2
        exit "${E_NO_ARCH_AUDIT}"
    fi
    tmp_dir="$(mktemp -d)"
    trap cleanup EXIT

    write_report report.txt
    write_report upgradable.txt --upgradable
    install -d -m 0755 "${OUT_DIR}"
    install -m 0644 "${tmp_dir}/report.txt" "${tmp_dir}/upgradable.txt" "${OUT_DIR}/"
}

main "$@"
