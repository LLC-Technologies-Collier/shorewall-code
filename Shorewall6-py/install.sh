#!/bin/sh
set -eu
PRODUCT=shorewall6-py

if [ -n "${1:-}" ] && [ -f "$1" ]; then
    . "$1"
elif [ -f ./shorewallrc ]; then
    . ./shorewallrc
fi

DESTDIR="${DESTDIR:-}"
SBINDIR="${SBINDIR:-/usr/sbin}"
LIBEXECDIR="${LIBEXECDIR:-/usr/libexec}"
SYSTEMD="${SYSTEMD:-/lib/systemd/system}"

install -d -m 0755 "${DESTDIR}${SBINDIR}"
sed "s|/usr/libexec/shorewall-py|${LIBEXECDIR}/shorewall-py|g" bin/shorewall6-py \
    > "${DESTDIR}${SBINDIR}/shorewall6-py"
chmod 0755 "${DESTDIR}${SBINDIR}/shorewall6-py"

if [ -n "${SYSTEMD}" ]; then
    install -d -m 0755 "${DESTDIR}${SYSTEMD}"
    sed "s|/usr/sbin/shorewall6-py|${SBINDIR}/shorewall6-py|g" shorewall6-py.service \
        > "${DESTDIR}${SYSTEMD}/shorewall6-py.service"
    chmod 0644 "${DESTDIR}${SYSTEMD}/shorewall6-py.service"
fi
