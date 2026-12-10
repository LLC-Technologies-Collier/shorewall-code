#!/usr/bin/env bash
# Shorewall 6.0 (+nftables -xtables) automated verification suite
set -euo pipefail

SW_REPO="$(cd "$(dirname "$0")/.." && pwd)"
NFT_BIN="${NFT:-$(command -v nft || echo /usr/sbin/nft)}"

echo "=== 1. Perl module syntax checks ==="
for mod in Config.pm Nft.pm Chains.pm Misc.pm Compiler.pm; do
  perl -I"${SW_REPO}/Shorewall/Perl" -c "${SW_REPO}/Shorewall/Perl/Shorewall/${mod}"
done

echo "=== 2. POSIX shell runtime syntax checks ==="
for f in \
  Shorewall-core/lib.core \
  Shorewall-core/lib.common \
  Shorewall-core/lib.cli \
  Shorewall/Perl/lib.runtime \
  Shorewall/lib.cli-std \
  Shorewall-lite/shorecap \
  Shorewall6-lite/shorecap; do
  sh -n "${SW_REPO}/${f}"
  echo "  sh -n OK: ${f}"
done

run_sample() {
  local name="$1" fam="$2" src="$3" extra_path="$4"
  local dir="/tmp/sw6_suite_${name}"
  local out="/tmp/sw6_suite_${name}.nft"
  rm -rf "${dir}"
  mkdir -p "${dir}"
  cp -a "${src}"/* "${dir}/"
  touch "${dir}/conntrack"

  unshare -Urn perl -I"${SW_REPO}/Shorewall/Perl" \
    "${SW_REPO}/Shorewall/Perl/compiler.pl" \
    --verbose=0 \
    --preview \
    --family="${fam}" \
    --directory="${dir}" \
    --shorewallrc="${SW_REPO}/Shorewall-core/shorewallrc.debian.systemd" \
    --config_path="${dir}:${extra_path}:${SW_REPO}/Shorewall:${SW_REPO}/Shorewall/Macros:${SW_REPO}/Shorewall/Actions" \
    | sed '/^Shorewall6\? configuration verified$/d' > "${out}"

  unshare -Urn "${NFT_BIN}" -c -f "${out}"
  echo "  sample ${name} (IPv${fam}, $(wc -l < "${out}") lines): PASS"
}

echo "=== 3. End-to-end compiler.pl --preview + nft -c -f ==="
run_sample "v4_one_if"  4 "${SW_REPO}/Shorewall/Samples/one-interface"    "${SW_REPO}/Shorewall"
run_sample "v4_two_if"  4 "${SW_REPO}/Shorewall/Samples/two-interfaces"   "${SW_REPO}/Shorewall"
run_sample "v6_one_if"  6 "${SW_REPO}/Shorewall6/Samples6/one-interface"  "${SW_REPO}/Shorewall6:${SW_REPO}/Shorewall6/Macros"
run_sample "v6_two_if"  6 "${SW_REPO}/Shorewall6/Samples6/two-interfaces" "${SW_REPO}/Shorewall6:${SW_REPO}/Shorewall6/Macros"

echo "=== 4. Live isolated netns load / product_is_started / clear ==="
unshare -Urn sh -c "
set -eu
NFT=${NFT_BIN}
g_nft_family=ip
g_nft_table=shorewall
. ${SW_REPO}/Shorewall-core/lib.common
! product_is_started
\$NFT -f /tmp/sw6_suite_v4_one_if.nft
product_is_started
\$NFT delete table ip shorewall
! product_is_started
"
echo "  live netns load/status/clear: PASS"

echo "=== 5. Live netns dynamic vmap + POSIX awk state-preservation test ==="
unshare -Urn sh -c "
set -eu
NFT=${NFT_BIN}
\$NFT -f /tmp/sw6_suite_v4_one_if.nft
\$NFT add element ip shorewall dynamic_src_vmap '{ 198.51.100.10 timeout 300s : drop, 203.0.113.0/24 : drop }'
STATE=\$(\$NFT list map ip shorewall dynamic_src_vmap | awk '
  /elements = \\{/ { in_el=1; sub(/.*elements = \\{/, \"\") }
  in_el {
    if (/\\}/) { sub(/\\}.*/, \"\"); in_el=0 }
    n = split(\$0, parts, \",\")
    for (i=1; i<=n; i++) {
      s = parts[i]
      gsub(/^[ \\t]+|[ \\t]+\$/, \"\", s)
      if (s == \"\" || s ~ /expires 0s/) continue
      gsub(/timeout [^ ]+ /, \"\", s)
      gsub(/expires /, \"timeout \", s)
      print \"add element ip shorewall dynamic_src_vmap { \" s \" }\"
    }
  }
')
{ cat /tmp/sw6_suite_v4_one_if.nft; printf '%s\n' \"\$STATE\"; } | \$NFT -f -
\$NFT list map ip shorewall dynamic_src_vmap | grep -q '198.51.100.10'
\$NFT list map ip shorewall dynamic_src_vmap | grep -q '203.0.113.0/24'
"
echo "  dynamic vmap reload preservation: PASS"
echo "=== [6/6] Stage 6: Xtables-Free Poisoned-PATH Gate ==="
POISON_DIR=$(mktemp -d)
trap 'rm -rf "$POISON_DIR"' EXIT
for bin in iptables ip6tables iptables-restore ip6tables-restore iptables-save ip6tables-save ipset arptables ebtables; do
    cat > "$POISON_DIR/$bin" << 'PBIN'
#!/bin/sh
echo "FATAL: xtables binary $0 invoked under BACKEND=nft" >&2
exit 99
PBIN
    chmod 755 "$POISON_DIR/$bin"
done

# Verify lib.cli / lib.cli-std succeed with poisoned PATH and nonexistent IPTABLES/IPSET
PATH="$POISON_DIR:/usr/sbin:/sbin:$PATH" unshare -Urn sh -c '
    set -e
    . ./Shorewall-core/lib.common
    . ./Shorewall-core/lib.cli
    . ./Shorewall/lib.cli-std
    g_family=4; g_nft_family=ip; g_nft_table=shorewall; BACKEND=nft
    g_product=Shorewall; SHOREWALL_VERSION=6.0.0; g_hostname=test; VARDIR="'"$POISON_DIR"'"
    IPTABLES=/nonexistent/iptables; IP6TABLES=/nonexistent/ip6tables; IPSET=/nonexistent/ipset
    NFT=$(mywhich nft 2>/dev/null || true)
    [ -n "$NFT" ] || exit 1
    g_tool="$NFT"
    show_events >/dev/null
    show_saves_command >/dev/null
    show_tc "" >/dev/null 2>&1 || true
    echo "  PASS: poisoned-PATH lib.cli / lib.cli-std checks"
'

# Static audit of compiled firewall output under BACKEND=nft (must not emit unguarded xtables/ipset calls)
for spec in "4:${SW_REPO}/Shorewall/Samples/one-interface:${SW_REPO}/Shorewall" "6:${SW_REPO}/Shorewall6/Samples6/one-interface:${SW_REPO}/Shorewall6"; do
    fam="${spec%%:*}"; rest="${spec#*:}"
    src="${rest%%:*}"; extra="${rest#*:}"
    dir="$POISON_DIR/cfg_v${fam}"
    OUT_FW="$POISON_DIR/fw_v${fam}.sh"
    mkdir -p "$dir"
    cp -a "$src"/* "$dir/"
    touch "$dir/conntrack"
    PATH="$POISON_DIR:/usr/sbin:/sbin:$PATH" unshare -Urn perl -I"${SW_REPO}/Shorewall/Perl" \
        "${SW_REPO}/Shorewall/Perl/compiler.pl" \
        --verbose=0 \
        --family="${fam}" \
        --directory="${dir}" \
        --shorewallrc="${SW_REPO}/Shorewall-core/shorewallrc.debian.systemd" \
        --config_path="${dir}:${extra}:${SW_REPO}/Shorewall:${SW_REPO}/Shorewall/Macros:${SW_REPO}/Shorewall/Actions" \
        "$OUT_FW" >/dev/null
    [ -s "$OUT_FW" ] || { echo "  FAIL: compiler.pl did not emit $OUT_FW" >&2; exit 1; }
    if sed 's/#.*//' "$OUT_FW" | awk '/^setup_netfilter\(\)/,0 { print }' | \
       grep -nE '(\$IPTABLES|\$IP6TABLES|\b(iptables-restore|ip6tables-restore|iptables-save|ip6tables-save|do_iptables|run_iptables|ipset|arptables|ebtables)\b)'; then
        echo "  FAIL: unguarded xtables/ipset call found in compiled $OUT_FW" >&2
        exit 1
    fi
    echo "  PASS: static xtables-free audit on IPv${fam} one-interface"
done

echo "=== ALL CHECKS PASSED ==="
