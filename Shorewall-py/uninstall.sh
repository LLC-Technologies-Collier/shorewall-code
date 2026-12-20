#!/bin/sh
set -eu

DESTDIR="${DESTDIR:-}"
SBINDIR="${SBINDIR:-/usr/sbin}"
LIBEXECDIR="${LIBEXECDIR:-/usr/libexec}"
SYSTEMD="${SYSTEMD:-/lib/systemd/system}"

rm -f "${DESTDIR}${SBINDIR}/shorewall-py"
rm -rf "${DESTDIR}${LIBEXECDIR}/shorewall-py"
[ -n "${SYSTEMD}" ] && rm -f "${DESTDIR}${SYSTEMD}/shorewall-py.service"
