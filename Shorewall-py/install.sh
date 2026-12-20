#!/bin/sh
set -eu
PRODUCT=shorewall-py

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
install -d -m 0755 "${DESTDIR}${LIBEXECDIR}/shorewall-py"
cp -a src/shorewall_nft "${DESTDIR}${LIBEXECDIR}/shorewall-py/"

sed "s|/usr/libexec/shorewall-py|${LIBEXECDIR}/shorewall-py|g" bin/shorewall-py \
    > "${DESTDIR}${SBINDIR}/shorewall-py"
chmod 0755 "${DESTDIR}${SBINDIR}/shorewall-py"

if [ -n "${SYSTEMD}" ]; then
    install -d -m 0755 "${DESTDIR}${SYSTEMD}"
    sed "s|/usr/sbin/shorewall-py|${SBINDIR}/shorewall-py|g" shorewall-py.service \
        > "${DESTDIR}${SYSTEMD}/shorewall-py.service"
    chmod 0644 "${DESTDIR}${SYSTEMD}/shorewall-py.service"
fi
