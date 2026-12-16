#!/usr/bin/env bash
# Shorewall 6.0 (+nftables -xtables) automated verification & security regression suite
set -euo pipefail

SW_REPO="$(cd "$(dirname "$0")/.." && pwd)"
NFT_BIN="${NFT:-$(command -v nft || echo /usr/sbin/nft)}"

# Auto-detect upstream (Shorewall/) vs Debian (shorewall/) directory layout
if [ -d "${SW_REPO}/Shorewall" ]; then
    D_SW="Shorewall"
    D_SW6="Shorewall6"
    D_CORE="Shorewall-core"
    D_INIT="Shorewall-init"
    D_LITE="Shorewall-lite"
    D_LITE6="Shorewall6-lite"
else
    D_SW="shorewall"
    D_SW6="shorewall6"
    D_CORE="shorewall-core"
    D_INIT="shorewall-init"
    D_LITE="shorewall-lite"
    D_LITE6="shorewall6-lite"
fi

echo "=== 1. Perl module syntax checks ==="
for mod in "${SW_REPO}/${D_SW}/Perl/Shorewall/"*.pm; do
    perl -I"${SW_REPO}/${D_SW}/Perl" -c "${mod}"
done

echo "=== 2. POSIX shell runtime syntax checks ==="
for f in \
    "${D_CORE}/lib.core" \
    "${D_CORE}/lib.common" \
    "${D_CORE}/lib.cli" \
    "${D_CORE}/stop_service.debian" \
    "${D_SW}/Perl/lib.runtime" \
    "${D_SW}/lib.cli-std" \
    "${D_INIT}/shorewall-init" \
    "${D_INIT}/init.debian.sh" \
    "${D_LITE}/shorecap" \
    "${D_LITE6}/shorecap"; do
    sh -n "${SW_REPO}/${f}"
    echo "  sh -n OK: ${f}"
done
if [ -d "${SW_REPO}/debian" ]; then
    for f in debian/shorewall.postinst debian/shorewall6.postinst debian/shorewall-lite.postinst debian/shorewall6-lite.postinst; do
        [ -f "${SW_REPO}/${f}" ] || continue
        sh -n "${SW_REPO}/${f}"
        echo "  sh -n OK: ${f}"
    done
fi

run_sample() {
    local name="$1" fam="$2" src="$3" extra_path="$4"
    local dir="/tmp/sw6_suite_${name}"
    local out="/tmp/sw6_suite_${name}.nft"
    rm -rf "${dir}"
    mkdir -p "${dir}"
    cp -a "${src}"/* "${dir}/"
    touch "${dir}/conntrack"

    unshare -Urn perl -I"${SW_REPO}/${D_SW}/Perl" \
        "${SW_REPO}/${D_SW}/Perl/compiler.pl" \
        --verbose=0 \
        --preview \
        --family="${fam}" \
        --directory="${dir}" \
        --shorewallrc="${SW_REPO}/${D_CORE}/shorewallrc.debian.systemd" \
        --config_path="${dir}:${extra_path}:${SW_REPO}/${D_SW}:${SW_REPO}/${D_SW}/Macros:${SW_REPO}/${D_SW}/Actions" \
        | sed '/^Shorewall6\? configuration verified$/d' > "${out}"

    unshare -Urn "${NFT_BIN}" -c -f "${out}"

    # Regression check: zone chains must emit ct state established,related, never bare unconditional accept
    if grep -Eq '^[[:space:]]+(counter[[:space:]]+)?accept$' "${out}"; then
        # Verify no bare accept exists inside filter_net-fw or filter_net2fw
        if awk '/chain filter_net[-2]fw \{/,/^\s*\}/' "${out}" | grep -Eq '^[[:space:]]+(counter[[:space:]]+)?accept$'; then
            echo "  FAIL: bare unconditional accept found in filter_net-fw of ${out}!" >&2
            exit 1
        fi
    fi
    grep -q 'ct state established,related' "${out}" || {
        echo "  FAIL: expected 'ct state established,related' missing from ${out}!" >&2
        exit 1
    }

    echo "  sample ${name} (IPv${fam}, $(wc -l < "${out}") lines): PASS"
}

echo "=== 3. End-to-end compiler.pl --preview + nft -c -f ==="
run_sample "v4_one_if"  4 "${SW_REPO}/${D_SW}/Samples/one-interface"     "${SW_REPO}/${D_SW}"
run_sample "v4_two_if"  4 "${SW_REPO}/${D_SW}/Samples/two-interfaces"    "${SW_REPO}/${D_SW}"
run_sample "v6_one_if"  6 "${SW_REPO}/${D_SW6}/Samples6/one-interface"   "${SW_REPO}/${D_SW6}:${SW_REPO}/${D_SW6}/Macros"
run_sample "v6_two_if"  6 "${SW_REPO}/${D_SW6}/Samples6/two-interfaces"  "${SW_REPO}/${D_SW6}:${SW_REPO}/${D_SW6}/Macros"

echo "=== 4. Live isolated netns load / product_is_started / clear ==="
unshare -Urn sh -c "
set -eu
NFT=${NFT_BIN}
g_nft_family=ip
g_nft_table=shorewall
BACKEND=nft
. ${SW_REPO}/${D_CORE}/lib.common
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

echo "=== 6. Xtables-Free Poisoned-PATH Gate ==="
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

PATH="$POISON_DIR:/usr/sbin:/sbin:$PATH" unshare -Urn sh -c '
    set -e
    . "'"${SW_REPO}/${D_CORE}/lib.common"'"
    . "'"${SW_REPO}/${D_CORE}/lib.cli"'"
    . "'"${SW_REPO}/${D_SW}/lib.cli-std"'"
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

for spec in "4:${SW_REPO}/${D_SW}/Samples/one-interface:${SW_REPO}/${D_SW}" "6:${SW_REPO}/${D_SW6}/Samples6/one-interface:${SW_REPO}/${D_SW6}"; do
    fam="${spec%%:*}"; rest="${spec#*:}"
    src="${rest%%:*}"; extra="${rest#*:}"
    dir="$POISON_DIR/cfg_v${fam}"
    OUT_FW="$POISON_DIR/fw_v${fam}.sh"
    mkdir -p "$dir"
    cp -a "$src"/* "$dir/"
    touch "$dir/conntrack"
    PATH="$POISON_DIR:/usr/sbin:/sbin:$PATH" unshare -Urn perl -I"${SW_REPO}/${D_SW}/Perl" \
        "${SW_REPO}/${D_SW}/Perl/compiler.pl" \
        --verbose=0 \
        --family="${fam}" \
        --directory="${dir}" \
        --shorewallrc="${SW_REPO}/${D_CORE}/shorewallrc.debian.systemd" \
        --config_path="${dir}:${extra}:${SW_REPO}/${D_SW}:${SW_REPO}/${D_SW}/Macros:${SW_REPO}/${D_SW}/Actions" \
        "$OUT_FW" >/dev/null
    [ -s "$OUT_FW" ] || { echo "  FAIL: compiler.pl did not emit $OUT_FW" >&2; exit 1; }
    if sed 's/#.*//' "$OUT_FW" | awk '/^setup_netfilter\(\)/,0 { print }' | \
       grep -nE '(\$IPTABLES|\$IP6TABLES|\b(iptables-restore|ip6tables-restore|iptables-save|ip6tables-save|do_iptables|run_iptables|ipset|arptables|ebtables)\b)'; then
        echo "  FAIL: unguarded xtables/ipset call found in compiled $OUT_FW" >&2
        exit 1
    fi
    echo "  PASS: static xtables-free audit on IPv${fam} one-interface"
done

echo "=== 7. Security Regression & Fail-Closed Tests ==="
POISON_DIR="$POISON_DIR" NFT_BIN="$NFT_BIN" perl -I"${SW_REPO}/${D_SW}/Perl" -e '
use strict;
use warnings;
use Shorewall::Config qw(F_IPV4 F_IPV6 %config);
use Shorewall::Nft;

$config{BACKEND} = "nft";
$config{NFT_COUNTERS} = 1;
my $ch = { name => "net-fw" };

sub must_match {
    my ($desc, $irule, $re, $fam) = @_;
    $fam //= F_IPV4;
    my $r = translate_irule($ch, $irule, $fam, "filter");
    die "FAIL [$desc]: got undef\n" unless defined $r;
    die "FAIL [$desc]: \"$r\" did not match $re\n" unless $r =~ $re;
    print "  PASS: $desc => $r\n";
}

sub must_die {
    my ($desc, $irule, $fam) = @_;
    $fam //= F_IPV4;
    my $ok = eval { translate_irule($ch, $irule, $fam, "filter"); 1 };
    die "FAIL [$desc]: expected fatal_error but succeeded\n" if $ok;
    print "  PASS (rejected): $desc\n";
}

# C-1: rpfilter --validmark --invert
must_match("C-1 rpfilter --validmark --invert",
    { matches => ["rpfilter"], rpfilter => "--validmark --invert", target => "DROP" },
    qr/^fib saddr \. mark \. iif oif 0 counter drop$/);

# C-2: IPsec policy (--pol none and --pol ipsec --dir out in either order)
must_match("C-2 policy --pol none --dir in",
    { matches => ["policy"], policy => "--pol none --dir in", target => "DROP" },
    qr/^meta ipsec missing counter drop$/);
must_match("C-2 policy --pol none --dir out",
    { matches => ["policy"], policy => "--pol none --dir out", target => "DROP" },
    qr/^rt ipsec missing counter drop$/);
must_match("C-2 policy --pol ipsec --dir out",
    { matches => ["policy"], policy => "--pol ipsec --dir out", target => "RETURN" },
    qr/^rt ipsec exists counter return$/);
must_die("C-2 policy unsupported --mode tunnel",
    { matches => ["policy"], policy => "--pol ipsec --mode tunnel --dir in", target => "ACCEPT" });

# C-3: conntrack --ctstate, fail-closed on unsupported modules/tokens, OLD_CONNTRACK_MATCH=0, hashlimit
must_match("C-3 conntrack --ctstate ESTABLISHED,RELATED",
    { matches => ["conntrack --ctstate"], "conntrack --ctstate" => "ESTABLISHED,RELATED", target => "ACCEPT" },
    qr/^ct state established,related counter accept$/);
must_die("C-3 post-option negation --ctstate ! ESTABLISHED",
    { matches => ["conntrack --ctstate"], "conntrack --ctstate" => "! ESTABLISHED", target => "ACCEPT" });
must_die("C-3 unsupported module recent",
    { matches => ["recent"], recent => "--name foo --rcheck", target => "DROP" });
must_die("C-3 unknown bare token",
    { matches => "BOGUS_TOKEN", target => "ACCEPT" });
die "FAIL [C-3 OLD_CONNTRACK_MATCH must be 0]\n" if Shorewall::Config::detect_nft_capability("OLD_CONNTRACK_MATCH");
print "  PASS: C-3 OLD_CONNTRACK_MATCH == 0\n";
must_match("C-3 hashlimit per-srcip dynamic meter",
    { matches => ["hashlimit"], hashlimit => "--hashlimit-upto 5/min --hashlimit-burst 3 --hashlimit-mode srcip --hashlimit-name ssh", target => "ACCEPT" },
    qr/^add \@hl_ssh \{ ip saddr limit rate 5\/minute burst 3 packets \} counter accept$/);
must_die("C-3 hashlimit unsupported mode srcport",
    { matches => ["hashlimit"], hashlimit => "--hashlimit-upto 5/min --hashlimit-mode srcport --hashlimit-name bad", target => "ACCEPT" });

# C-4: multi-tuple --match-set rejected, single-tuple set --match-set & SET target supported
must_die("C-4 multi-tuple --match-set src,dst rejected",
    { matches => ["set"], set => "--match-set allowpair src,dst", target => "ACCEPT" });
must_match("C-4 compound set --match-set",
    { matches => ["set --match-set"], "set --match-set" => "SW_DBL4 src", target => "DROP" },
    qr/^ip saddr \@SW_DBL4 counter drop$/);
must_match("C-4 SET --add-set target",
    { matches => [], target => "SET", targetopts => "--add-set SW_DBL4 src --exist --timeout 300" },
    qr/^counter add \@SW_DBL4 \{ ip saddr timeout 300s \}$/);

# H-1: comment/prefix newline rejected; shell metacharacters safely escaped in both CAT_MODE and CMD_MODE
must_die("H-1 newline in comment rejected",
    { matches => [], target => "ACCEPT", comment => "ok\ndrop" });
must_die("H-1 newline in log prefix rejected",
    { matches => [], target => "LOG", targetopts => "--log-prefix \"bad\nline\"" });
my $evil = translate_irule($ch, { matches => [], target => "ACCEPT", comment => q{$(touch /tmp/sw_pwn) `id` "q"} }, F_IPV4, "filter");
my $heredoc_safe = Shorewall::Nft::_escape_for_shell_heredoc($evil);
my $marker = "$ENV{POISON_DIR}/pwned_marker";
my $script = "cat << __EOF__\n$heredoc_safe\n__EOF__\n";
$script =~ s{/tmp/sw_pwn}{$marker}g;
my $rendered = `sh -c \x27$script\x27`;
die "FAIL [H-1 CAT_MODE command substitution executed!]\n" if -e $marker;
die "FAIL [H-1 CAT_MODE escaped comment mangled: $rendered]\n" unless $rendered =~ /touch/;
open(my $nfh, "|-", "unshare", "-Urn", $ENV{NFT_BIN}, "-c", "-f", "-") or die "open nft: $!";
print $nfh "table ip t { chain c { $rendered }; }\n";
close($nfh);
die "FAIL [H-1 CAT_MODE rendered rule rejected by nft -c -f]\n" unless $? == 0;
print "  PASS: H-1 CAT_MODE heredoc escaping neutralizes \$(...) and backticks + passes nft -c -f\n";

my $cmd_safe = Shorewall::Nft::_escape_for_cmd_echo($evil);
my $cmd_script = "echo \"$cmd_safe\"";
$cmd_script =~ s{/tmp/sw_pwn}{$marker}g;
my $cmd_rendered = `sh -c \x27$cmd_script\x27`;
die "FAIL [H-1 CMD_MODE command substitution executed!]\n" if -e $marker;
open(my $nfh2, "|-", "unshare", "-Urn", $ENV{NFT_BIN}, "-c", "-f", "-") or die "open nft: $!";
print $nfh2 "table ip t { chain c { $cmd_rendered }; }\n";
close($nfh2);
die "FAIL [H-1 CMD_MODE rendered rule rejected by nft -c -f]\n" unless $? == 0;
print "  PASS: H-1 CMD_MODE echo escaping neutralizes \$(...) and backticks + passes nft -c -f\n";

# M-3: empty verdict on incomplete target fails closed
must_die("M-3 empty verdict on incomplete CONNMARK target",
    { matches => ["p"], p => "tcp", target => "CONNMARK", targetopts => "--unknown-opt" });

# M-4: chain name collision fails closed
my $col_ok = eval {
    my %ct = ( filter => {
        "a+b" => { name => "a+b", builtin => 0, referenced => 1, rules => [] },
        "a:b" => { name => "a:b", builtin => 0, referenced => 1, rules => [] },
    });
    Shorewall::Nft::_serialize_nft_tables(F_IPV4, \%ct, ["filter"], [], {
        ensure_cat => sub {}, ensure_cmd => sub {}, emit_cat => sub {}, emit_cmd => sub {},
    }, 1);
    1;
};
die "FAIL [M-4 chain name collision should have died]\n" if $col_ok;
print "  PASS (rejected): M-4 chain name collision (a+b vs a:b)\n";
'

# H-2: lib.cli strict validators
sh -c '
    set -e
    . "'"${SW_REPO}/${D_CORE}/lib.common"'"
    . "'"${SW_REPO}/${D_CORE}/lib.cli"'"
    _nft_validate_addr "198.51.100.10" ip
    _nft_validate_addr "198.51.100.0/24" ip
    _nft_validate_addr "198.51.100.1-198.51.100.9" ip
    _nft_validate_addr "2001:db8::1/64" ip6
    ! _nft_validate_addr "1.2.3.4 : accept , 0.0.0.0/0" ip
    ! _nft_validate_addr "1.2.3.4; delete table ip shorewall" ip
    ! _nft_validate_addr "1.2.3.4 }" ip
    ! _nft_validate_addr "2001:db8::1 : accept" ip6
    _nft_validate_ident "net_eth0"
    ! _nft_validate_ident "net;drop"
    ! _nft_validate_filename "../etc/passwd"
    _nft_validate_filename ".safe"
    echo "  PASS: H-2 lib.cli address/ident/filename validators"
'

# H-5: stop_service rejects invalid product names
if sh "${SW_REPO}/${D_CORE}/stop_service.debian" "../etc/passwd" >/dev/null 2>&1; then
    echo "  FAIL: stop_service accepted invalid product name" >&2
    exit 1
fi
echo "  PASS: H-5 stop_service.debian product whitelist"

echo "=== ALL CHECKS PASSED ==="
