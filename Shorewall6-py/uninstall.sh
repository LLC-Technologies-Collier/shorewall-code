#!/bin/sh
set -eu

DESTDIR="${DESTDIR:-}"
SBINDIR="${SBINDIR:-/usr/sbin}"
SYSTEMD="${SYSTEMD:-/lib/systemd/system}"

rm -f "${DESTDIR}${SBINDIR}/shorewall6-py"
[ -n "${SYSTEMD}" ] && rm -f "${DESTDIR}${SYSTEMD}/shorewall6-py.service"
