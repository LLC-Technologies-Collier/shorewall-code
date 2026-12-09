#
# Shorewall 6.0 -- /usr/share/shorewall/Shorewall/Nft.pm
#
# Native nftables backend for Shorewall 6.0 (+nftables -xtables).
# Consumes Shorewall::Chains irule hashrefs directly and emits atomic
# nftables rulesets (table ip shorewall / table ip6 shorewall) with
# <table_name>_<chain_name> prefixing and FD 3 CAT_MODE/CMD_MODE streaming.
#

package Shorewall::Nft;

use strict;
use warnings;

use Shorewall::Config qw(
    :DEFAULT
    F_IPV4
    F_IPV6
    %config
    %globals
    have_capability
    fatal_error
    warning_message
    compiletime
);

our @ISA = qw( Exporter );

our @EXPORT = qw(
    nft_family
    nft_chain_name
    nft_base_chain_hook
    translate_irule
    create_nft_load
    preview_nft_load
    create_nft_stop_load
);

our $VERSION = '6.0_0';

#
# Supported xtables match modules under BACKEND=nft (strict whitelist)
#
my %SUPPORTED_MODULES = map { $_ => 1 } qw(
    conntrack
    state
    tcp
    udp
    icmp
    icmp6
    multiport
    iprange
    addrtype
    owner
    connlimit
    limit
    hashlimit
    mark
    connmark
    mac
    set
    comment
    policy
    rpfilter
);

#
# Return nftables address family ('ip' or 'ip6')
#
sub nft_family( $ ) {
    my $family = shift;
    return $family == F_IPV4 ? 'ip' : 'ip6';
}

#
# Deterministic chain naming: <table_name>_<chain_name>
# Eliminates cross-table builtin and user-chain collisions inside a unified
# table ip shorewall / table ip6 shorewall.
#
sub nft_chain_name( $$ ) {
    my ( $table, $chain ) = @_;
    $chain =~ s/~/sw_/g;
    $chain =~ s/[^A-Za-z0-9_.-]/_/g;
    return "${table}_${chain}";
}

#
# Return nftables base chain hook specification for a builtin xtables chain
#
my %BASE_HOOKS = (
    filter => {
        PREROUTING  => 'type filter hook prerouting priority filter',
        INPUT       => 'type filter hook input priority filter',
        FORWARD     => 'type filter hook forward priority filter',
        OUTPUT      => 'type filter hook output priority filter',
    },
    nat => {
        PREROUTING  => 'type nat hook prerouting priority dstnat',
        INPUT       => 'type nat hook input priority 100',
        OUTPUT      => 'type nat hook output priority -100',
        POSTROUTING => 'type nat hook postrouting priority srcnat',
    },
    mangle => {
        PREROUTING  => 'type filter hook prerouting priority mangle',
        INPUT       => 'type filter hook input priority mangle',
        FORWARD     => 'type filter hook forward priority mangle',
        OUTPUT      => 'type filter hook output priority mangle',
        POSTROUTING => 'type filter hook postrouting priority mangle',
    },
    raw => {
        PREROUTING  => 'type filter hook prerouting priority raw',
        OUTPUT      => 'type filter hook output priority raw',
    },
);

sub nft_base_chain_hook( $$$ ) {
    my ( $table, $chain, $policy ) = @_;
    my $hook = $BASE_HOOKS{$table}{$chain};
    return undef unless defined $hook;

    my $pol = lc( $policy || 'ACCEPT' );
    $pol = 'accept' unless $pol eq 'drop' || $pol eq 'accept';
    return "$hook; policy $pol;";
}

#
# Helper: parse hex or decimal integer
#
sub _parse_num( $ ) {
    my $v = shift;
    return 0 unless defined $v && length $v;
    return $v =~ /^0x/i ? hex($v) : int($v);
}

#
# Helper: safely format a double-quoted nftables string literal.
# Rejects control characters and newlines to prevent ruleset line injection.
# Note: nftables scanner does not support \" escapes inside double-quoted strings,
# so double quotes are rejected in structural tokens and mapped to ' in prose strings.
#
sub _nft_quote_str( $$ ) {
    my ( $str, $context ) = @_;
    $str = '' unless defined $str;
    if ( $str =~ /[\x00-\x1f\x7f]/ ) {
        fatal_error "Control character or newline rejected in nftables $context";
    }
    if ( $context =~ /^(?:rule comment|log prefix|nflog prefix)$/ ) {
        $str =~ tr/"/'/;
    } elsif ( $str =~ /["\\]/ ) {
        fatal_error "Disallowed quote or backslash in nftables $context";
    }
    return qq("$str");
}

#
# Helper: validate nftables set/identifier name
#
sub _validate_nft_ident( $$ ) {
    my ( $name, $context ) = @_;
    unless ( defined $name && $name =~ /^[A-Za-z_][A-Za-z0-9_.-]*$/ ) {
        my $disp = defined $name ? $name : '<undef>';
        fatal_error "Invalid nftables identifier '$disp' in $context";
    }
    return $name;
}

#
# Helper: sanitize hashlimit name to deterministic nftables set identifier
#
sub _hl_set_name( $ ) {
    my $name = shift // 'default';
    $name =~ s/[^A-Za-z0-9_]/_/g;
    return "hl_$name";
}

#
# Helper: escape a rendered nftables rule for emission inside an unquoted
# POSIX shell heredoc (cat >&3 << __EOF__) while preserving legitimate
# Shorewall runtime shell variables ($SW_*, $address, etc.) outside quotes.
#
sub _escape_for_shell_heredoc( $ ) {
    my $rule = shift;
    my $out  = '';
    my $pos  = 0;
    my $len  = length($rule);

    while ( $pos < $len ) {
        if ( substr( $rule, $pos ) =~ /\A"((?:[^"\\]|\\.)*)"/ ) {
            my $inner = $1;
            my $mlen  = length($inner) + 2;
            # Inside nft quoted literals (comment, prefix, helper, secmark, ifname):
            # double backslashes and escape $ and ` so shell heredoc emits exact literal
            $inner =~ s/\\/\\\\/g;
            $inner =~ s/\$/\\\$/g;
            $inner =~ s/`/\\`/g;
            $out  .= qq("$inner");
            $pos  += $mlen;
        } else {
            my $rest = substr( $rule, $pos );
            my $qidx = index( $rest, '"' );
            my $seg  = $qidx >= 0 ? substr( $rest, 0, $qidx ) : $rest;
            # Reject shell command substitution outside quoted literals
            if ( $seg =~ /\$\(|`/ ) {
                fatal_error "Shell command substitution rejected in nftables rule: $rule";
            }
            $out .= $seg;
            $pos += length($seg);
        }
    }
    return $out;
}

#
# Helper: escape a rendered nftables rule for emission inside a double-quoted
# CMD_MODE shell statement: echo "        $esc" >&3
#
sub _escape_for_cmd_echo( $ ) {
    my $rule = shift;
    my $out  = '';
    my $pos  = 0;
    my $len  = length($rule);

    while ( $pos < $len ) {
        if ( substr( $rule, $pos ) =~ /\A"((?:[^"\\]|\\.)*)"/ ) {
            my $inner = $1;
            my $mlen  = length($inner) + 2;
            $inner =~ s/\\/\\\\/g;
            $inner =~ s/"/\\"/g;
            $inner =~ s/\$/\\\$/g;
            $inner =~ s/`/\\`/g;
            $out  .= qq(\\"$inner\\");
            $pos  += $mlen;
        } else {
            my $rest = substr( $rule, $pos );
            my $qidx = index( $rest, '"' );
            my $seg  = $qidx >= 0 ? substr( $rest, 0, $qidx ) : $rest;
            if ( $seg =~ /\$\(|`/ ) {
                fatal_error "Shell command substitution rejected in CMD_MODE nftables rule: $rule";
            }
            $seg =~ s/\\/\\\\/g;
            $seg =~ s/`/\\`/g;
            $out .= $seg;
            $pos += length($seg);
        }
    }
    return $out;
}

#
# Helper: convert xtables port list/range (e.g., 80,443,8000:8080) to nft expr
#
sub _nft_ports( $ ) {
    my $spec = shift;
    $spec =~ s/:/-/g;
    if ( $spec =~ /,/ ) {
        my @parts = split /,/, $spec;
        return '{ ' . join( ', ', @parts ) . ' }';
    }
    return $spec;
}

#
# Helper: convert xtables interface name (eth+ -> eth*)
#
sub _nft_ifname( $ ) {
    my $if = shift;
    $if =~ s/\+$/*/;
    return _nft_quote_str( $if, 'interface name' );
}

#
# Helper: convert xtables MARK/CONNMARK val/mask using precomputed inverted 32-bit mask
# (nftables has no unary bitwise NOT '~' operator)
#
sub _nft_mark_set( $$$;$ ) {
    my ( $mode, $val_str, $mask_str, $reg ) = @_;
    $reg ||= 'meta mark';
    my $val  = _parse_num($val_str);
    my $mask = defined $mask_str ? _parse_num($mask_str) : 0xffffffff;

    if ( $mode eq 'set-mark' ) {
        if ( $mask == 0xffffffff ) {
            return sprintf( '%s set 0x%08x', $reg, $val );
        }
        my $inv    = ( ~$mask ) & 0xffffffff;
        my $masked = $val & $mask;
        return sprintf( '%s set %s & 0x%08x | 0x%08x', $reg, $reg, $inv, $masked );
    } elsif ( $mode eq 'set-xmark' ) {
        my $inv = ( ~$mask ) & 0xffffffff;
        return sprintf( '%s set %s & 0x%08x ^ 0x%08x', $reg, $reg, $inv, $val );
    } elsif ( $mode eq 'and-mark' ) {
        return sprintf( '%s set %s & 0x%08x', $reg, $reg, $val );
    } elsif ( $mode eq 'or-mark' ) {
        return sprintf( '%s set %s | 0x%08x', $reg, $reg, $val );
    } elsif ( $mode eq 'xor-mark' ) {
        return sprintf( '%s set %s ^ 0x%08x', $reg, $reg, $val );
    }
    return '';
}

#
# Helper: tokenize a match/option string respecting double-quoted strings
#
sub _tokenize( $ ) {
    my $str = shift;
    return () unless defined $str && length $str;
    my @tokens;
    while ( $str =~ /\G\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+))/gc ) {
        push @tokens, defined $1 ? $1 : ( defined $2 ? $2 : $3 );
    }
    return @tokens;
}

#
# Helper: translate REJECT --reject-with argument
#
my %REJECT_MAP = (
    'tcp-reset'             => 'reject with tcp reset',
    'icmp-net-unreachable'  => 'reject with icmp type net-unreachable',
    'icmp-host-unreachable' => 'reject with icmp type host-unreachable',
    'icmp-port-unreachable' => 'reject with icmp type port-unreachable',
    'icmp-proto-unreachable'=> 'reject with icmp type prot-unreachable',
    'icmp-net-prohibited'   => 'reject with icmp type net-prohibited',
    'icmp-host-prohibited'  => 'reject with icmp type host-prohibited',
    'icmp-admin-prohibited' => 'reject with icmp type admin-prohibited',
    'icmp6-no-route'        => 'reject with icmpv6 type no-route',
    'icmp6-adm-prohibited'  => 'reject with icmpv6 type admin-prohibited',
    'icmp6-addr-unreachable'=> 'reject with icmpv6 type addr-unreachable',
    'icmp6-port-unreachable'=> 'reject with icmpv6 type port-unreachable',
);

#
# Helper: normalize xtables rate unit suffix to nftables unit
#
sub _nft_rate( $ ) {
    my $v = shift;
    $v =~ s{/sec(?:ond)?$}{/second};
    $v =~ s{/min(?:ute)?$}{/minute};
    $v =~ s{/h(?:ou)?r$}{/hour};
    $v =~ s{/d(?:ay)?$}{/day};
    return $v;
}

#
# Translate a single Shorewall::Chains irule hashref into an nftables rule string.
# Returns undef if the irule is a pure comment or empty.
# Fails closed via fatal_error if any match token, module, or target cannot be
# faithfully translated.
#
sub translate_irule( $$$$ ) {
    my ( $chainref, $irule, $family, $table ) = @_;

    return undef unless ref($irule) eq 'HASH';

    my $fam     = nft_family($family);
    my $cname   = $chainref ? $chainref->{name} : 'unknown';
    my $target  = $irule->{target}     // '';
    my $topts   = $irule->{targetopts} // '';
    my $jump    = $irule->{jump}       // '';
    my $comment = $irule->{comment}    // '';

    # Build match token list from either Chains.pm irule ARRAYREF or plain string
    my %CONTROL_KEYS = map { $_ => 1 } qw(
        rule cmd origin dhcp mode cmdlevel simple matches complex t
        comment digest jump target targetopts
    );
    my @tokens;
    if ( ref( $irule->{matches} ) eq 'ARRAY' ) {
        my %seen_idx;
        for my $opt ( @{ $irule->{matches} } ) {
            next if $CONTROL_KEYS{$opt};
            my $val = $irule->{$opt};
            next unless defined $val;
            if ( ref($val) eq 'ARRAY' ) {
                my $idx = $seen_idx{$opt}++;
                $val = $val->[$idx];
                next unless defined $val;
            }
            my $v = "$val";
            if ( length($opt) == 1 ) {
                push @tokens, '!' if $v =~ s/^!\s+//;
                push @tokens, "-$opt", _tokenize($v);
            } elsif ( $opt =~ /^(?:dport|sport|dports|sports|icmp-type|icmpv6-type|tcp-flags|syn|src-range|dst-range|src-type|dst-type|uid-owner|gid-owner|connlimit-above|limit|limit-burst|mark|mac-source|ctstate|match-set)$/ ) {
                push @tokens, '!' if $v =~ s/^!\s+//;
                push @tokens, "--$opt", _tokenize($v);
            } else {
                # Module match: split compound keys like 'conntrack --ctstate' or 'set --match-set'
                push @tokens, '-m', _tokenize($opt), _tokenize($v);
            }
        }
    } else {
        @tokens = _tokenize( $irule->{matches} // '' );
    }

    my @exprs;
    my $proto               = '';
    my $cur_mod             = '';
    my $had_nontrivial_match = 0;
    my $i                   = 0;

    while ( $i < @tokens ) {
        my $neg = '';
        if ( $tokens[$i] eq '!' ) {
            $neg = '!= ';
            $i++;
            fatal_error "Dangling negation '!' in chain '$cname' under BACKEND=nft" if $i >= @tokens;
        }

        my $tok = $tokens[$i++];

        if ( $tok eq '-i' || $tok eq '--in-interface' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, 'iifname ' . $neg . _nft_ifname($v);
        } elsif ( $tok eq '-o' || $tok eq '--out-interface' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, 'oifname ' . $neg . _nft_ifname($v);
        } elsif ( $tok eq '-s' || $tok eq '--source' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            next if !$neg && ( $v eq '0.0.0.0/0' || $v eq '::/0' );
            $had_nontrivial_match = 1;
            push @exprs, "$fam saddr " . $neg . $v;
        } elsif ( $tok eq '-d' || $tok eq '--destination' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            next if !$neg && ( $v eq '0.0.0.0/0' || $v eq '::/0' );
            $had_nontrivial_match = 1;
            push @exprs, "$fam daddr " . $neg . $v;
        } elsif ( $tok eq '-p' || $tok eq '--protocol' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = lc( $tokens[$i++] );
            next if !$neg && $v eq 'all';
            $v = 'icmpv6' if $v eq 'ipv6-icmp' || $v eq '58';
            $v = 'icmp'   if $v eq '1';
            $v = 'tcp'    if $v eq '6';
            $v = 'udp'    if $v eq '17';
            $proto = $v unless $neg;
            $had_nontrivial_match = 1;
            push @exprs, "meta l4proto " . $neg . $v;
        } elsif ( $tok eq '--sport' || $tok eq '--source-port' || $tok eq '--sports' || $tok eq '--source-ports' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            my $p = $proto || 'th';
            $had_nontrivial_match = 1;
            push @exprs, "$p sport " . $neg . _nft_ports($v);
        } elsif ( $tok eq '--dport' || $tok eq '--destination-port' || $tok eq '--dports' || $tok eq '--destination-ports' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            my $p = $proto || 'th';
            $had_nontrivial_match = 1;
            push @exprs, "$p dport " . $neg . _nft_ports($v);
        } elsif ( $tok eq '--syn' ) {
            $had_nontrivial_match = 1;
            push @exprs, ( $neg ? 'tcp flags & (fin|syn|rst|ack) != syn' : 'tcp flags & (fin|syn|rst|ack) == syn' );
        } elsif ( $tok eq '--tcp-flags' ) {
            fatal_error "Missing arguments for '--tcp-flags' in chain '$cname'" if $i + 1 >= @tokens;
            my $mask = lc( $tokens[$i++] );
            my $comp = lc( $tokens[$i++] );
            $mask =~ s/all/fin,syn,rst,psh,ack,urg/g;
            $comp =~ s/all/fin,syn,rst,psh,ack,urg/g;
            $mask =~ s/,/|/g;
            $comp =~ s/,/|/g;
            my $op = $neg ? '!=' : '==';
            $comp = '0x0' if $comp eq 'none';
            $had_nontrivial_match = 1;
            push @exprs, "tcp flags & ($mask) $op $comp";
        } elsif ( $tok eq '--icmp-type' ) {
            fatal_error "Missing argument for '--icmp-type' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            if ( $v =~ m{^(\d+)/(\d+)$} ) {
                fatal_error "Negated ICMP type/code ($v) is not supported under BACKEND=nft" if $neg;
                push @exprs, "icmp type $1 icmp code $2";
            } else {
                push @exprs, "icmp type " . $neg . $v;
            }
        } elsif ( $tok eq '--icmpv6-type' ) {
            fatal_error "Missing argument for '--icmpv6-type' in chain '$cname'" if $i >= @tokens;
            my %ICMPV6_MAP = (
                'neighbor-solicitation'  => 'nd-neighbor-solicit',
                'neighbor-advertisement' => 'nd-neighbor-advert',
                'router-solicitation'    => 'nd-router-solicit',
                'router-advertisement'   => 'nd-router-advert',
            );
            my $v = $tokens[$i++];
            $v = $ICMPV6_MAP{ lc($v) } // $v;
            $had_nontrivial_match = 1;
            if ( $v =~ m{^(\d+)/(\d+)$} ) {
                fatal_error "Negated ICMPv6 type/code ($v) is not supported under BACKEND=nft" if $neg;
                push @exprs, "icmpv6 type $1 icmpv6 code $2";
            } else {
                push @exprs, "icmpv6 type " . $neg . $v;
            }
        } elsif ( $tok eq '-m' || $tok eq '--match' ) {
            fatal_error "Missing module name after '$tok' in chain '$cname'" if $i >= @tokens;
            my $mod = $tokens[$i++];
            if ( $neg ) {
                fatal_error "Negated module match '! -m $mod' is not supported in chain '$cname' under BACKEND=nft";
            }
            unless ( $SUPPORTED_MODULES{$mod} ) {
                fatal_error "Unsupported xtables match module '$mod' in chain '$cname' under BACKEND=nft";
            }
            $cur_mod = $mod;

            if ( $mod eq 'rpfilter' ) {
                $had_nontrivial_match = 1;
                my ( $loose, $validmark, $accept_local, $invert ) = ( 0, 0, 0, 0 );
                while ( $i < @tokens && $tokens[$i] =~ /^--(?:loose|validmark|accept-local|invert)$/ ) {
                    my $opt = $tokens[$i++];
                    $loose        = 1 if $opt eq '--loose';
                    $validmark    = 1 if $opt eq '--validmark';
                    $accept_local = 1 if $opt eq '--accept-local';
                    $invert       = 1 if $opt eq '--invert';
                }
                my $key = $loose ? 'saddr' : 'saddr . iif';
                $key = $loose ? 'saddr . mark' : 'saddr . mark . iif' if $validmark;
                if ( $invert ) {
                    push @exprs, 'fib saddr type != local' if $accept_local;
                    push @exprs, "fib $key oif 0";
                } else {
                    if ( $accept_local ) {
                        fatal_error "Non-inverted rpfilter --accept-local is not supported in chain '$cname' under BACKEND=nft";
                    }
                    push @exprs, "fib $key oif exists";
                }
            } elsif ( $mod eq 'policy' ) {
                $had_nontrivial_match = 1;
                my ( $pol, $dir ) = ( '', '' );
                while ( $i < @tokens && $tokens[$i] =~ /^--(?:pol|dir|mode|reqid|spi|proto|tunnel-src|tunnel-dst|strict|next)$/ ) {
                    my $sub = $tokens[$i++];
                    if ( $sub eq '--pol' ) {
                        fatal_error "Missing value for '--pol' in chain '$cname'" if $i >= @tokens;
                        $pol = lc( $tokens[$i++] );
                    } elsif ( $sub eq '--dir' ) {
                        fatal_error "Missing value for '--dir' in chain '$cname'" if $i >= @tokens;
                        $dir = lc( $tokens[$i++] );
                    } else {
                        fatal_error "Unsupported ipsec policy selector '$sub' in chain '$cname' under BACKEND=nft";
                    }
                }
                $dir ||= 'in';
                if ( $pol eq 'ipsec' && $dir eq 'in' ) {
                    push @exprs, 'meta ipsec exists';
                } elsif ( $pol eq 'ipsec' && $dir eq 'out' ) {
                    push @exprs, 'rt ipsec exists';
                } elsif ( $pol eq 'none' && $dir eq 'in' ) {
                    push @exprs, 'meta ipsec missing';
                } elsif ( $pol eq 'none' && $dir eq 'out' ) {
                    push @exprs, 'rt ipsec missing';
                } else {
                    fatal_error "Unsupported ipsec policy '--pol $pol --dir $dir' in chain '$cname' under BACKEND=nft";
                }
            } elsif ( $mod eq 'hashlimit' ) {
                $had_nontrivial_match = 1;
                my ( $upto, $burst, $hname, $hmode, $expire ) = ( '', '', '', '', 60 );
                while ( $i < @tokens && $tokens[$i] =~ /^--hashlimit-/ ) {
                    my $sub = $tokens[$i++];
                    if ( $sub eq '--hashlimit-upto' ) {
                        fatal_error "Missing value for '--hashlimit-upto' in chain '$cname'" if $i >= @tokens;
                        $upto = _nft_rate( $tokens[$i++] );
                    } elsif ( $sub eq '--hashlimit-burst' ) {
                        fatal_error "Missing value for '--hashlimit-burst' in chain '$cname'" if $i >= @tokens;
                        $burst = $tokens[$i++];
                    } elsif ( $sub eq '--hashlimit-name' ) {
                        fatal_error "Missing value for '--hashlimit-name' in chain '$cname'" if $i >= @tokens;
                        $hname = $tokens[$i++];
                    } elsif ( $sub eq '--hashlimit-mode' ) {
                        fatal_error "Missing value for '--hashlimit-mode' in chain '$cname'" if $i >= @tokens;
                        $hmode = lc( $tokens[$i++] );
                    } elsif ( $sub eq '--hashlimit-htable-expire' ) {
                        fatal_error "Missing value for '--hashlimit-htable-expire' in chain '$cname'" if $i >= @tokens;
                        my $ms = _parse_num( $tokens[$i++] );
                        $expire = int( ( $ms + 999 ) / 1000 ) || 1;
                    } elsif ( $sub eq '--hashlimit-htable-size' || $sub eq '--hashlimit-htable-max' ) {
                        fatal_error "Missing value for '$sub' in chain '$cname'" if $i >= @tokens;
                        $i++;
                    } else {
                        fatal_error "Unsupported hashlimit option '$sub' in chain '$cname' under BACKEND=nft";
                    }
                }
                fatal_error "hashlimit without --hashlimit-upto is not supported in chain '$cname' under BACKEND=nft"
                    unless length $upto;
                my $rate_expr = "limit rate $upto" . ( length $burst ? " burst $burst packets" : '' );
                if ( !length $hmode ) {
                    push @exprs, $rate_expr;
                } elsif ( $hmode eq 'srcip' || $hmode eq 'dstip' ) {
                    my $sname = _hl_set_name($hname);
                    my $field = $hmode eq 'srcip' ? "$fam saddr" : "$fam daddr";
                    push @exprs, "add \@$sname { $field $rate_expr }";
                } else {
                    fatal_error "Unsupported hashlimit mode '$hmode' in chain '$cname' under BACKEND=nft";
                }
            }
        } elsif ( $tok eq '--ctstate' || $tok eq '--state' ) {
            fatal_error "Missing argument for '$tok' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            if ( $v eq '!' ) {
                fatal_error "Post-option negation '$tok !' is not supported in chain '$cname' under BACKEND=nft";
            }
            $had_nontrivial_match = 1;
            push @exprs, "ct state " . $neg . lc($v);
        } elsif ( $tok eq '--src-range' ) {
            fatal_error "Missing argument for '--src-range' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "$fam saddr " . $neg . $v;
        } elsif ( $tok eq '--dst-range' ) {
            fatal_error "Missing argument for '--dst-range' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "$fam daddr " . $neg . $v;
        } elsif ( $tok eq '--src-type' ) {
            fatal_error "Missing argument for '--src-type' in chain '$cname'" if $i >= @tokens;
            my $v = lc( $tokens[$i++] );
            $had_nontrivial_match = 1;
            push @exprs, "fib saddr type " . $neg . $v;
        } elsif ( $tok eq '--dst-type' ) {
            fatal_error "Missing argument for '--dst-type' in chain '$cname'" if $i >= @tokens;
            my $v = lc( $tokens[$i++] );
            $had_nontrivial_match = 1;
            push @exprs, "fib daddr type " . $neg . $v;
        } elsif ( $tok eq '--uid-owner' ) {
            fatal_error "Missing argument for '--uid-owner' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "meta skuid " . $neg . $v;
        } elsif ( $tok eq '--gid-owner' ) {
            fatal_error "Missing argument for '--gid-owner' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "meta skgid " . $neg . $v;
        } elsif ( $tok eq '--connlimit-above' ) {
            fatal_error "Missing argument for '--connlimit-above' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "ct count over $v";
        } elsif ( $tok eq '--limit' ) {
            fatal_error "Missing argument for '--limit' in chain '$cname'" if $i >= @tokens;
            my $v = _nft_rate( $tokens[$i++] );
            my $burst = '';
            if ( $i + 1 < @tokens && $tokens[$i] eq '--limit-burst' ) {
                $i++;
                $burst = " burst $tokens[$i++] packets";
            }
            $had_nontrivial_match = 1;
            push @exprs, "limit rate $v$burst";
        } elsif ( $tok eq '--mark' ) {
            fatal_error "Missing argument for '--mark' in chain '$cname'" if $i >= @tokens;
            my $v   = $tokens[$i++];
            my $reg = ( $cur_mod eq 'connmark' ) ? 'ct mark' : 'meta mark';
            $had_nontrivial_match = 1;
            if ( $v =~ m{^([^/]+)/(.+)$} ) {
                my $op = $neg ? '!=' : '==';
                push @exprs, "$reg & $2 $op $1";
            } else {
                push @exprs, "$reg " . $neg . $v;
            }
        } elsif ( $tok eq '--mac-source' ) {
            fatal_error "Missing argument for '--mac-source' in chain '$cname'" if $i >= @tokens;
            my $v = $tokens[$i++];
            $had_nontrivial_match = 1;
            push @exprs, "ether saddr " . $neg . $v;
        } elsif ( $tok eq '--match-set' ) {
            fatal_error "Missing arguments for '--match-set' in chain '$cname'" if $i + 1 >= @tokens;
            my $setname = _validate_nft_ident( $tokens[$i++], '--match-set' );
            my $dirs    = $tokens[$i++];
            my @d       = split /,/, $dirs;
            unless ( @d == 1 && ( $d[0] eq 'src' || $d[0] eq 'dst' ) ) {
                fatal_error "Multi-dimensional or unsupported ipset direction '$dirs' for set '$setname' in chain '$cname' under BACKEND=nft";
            }
            my $field = $d[0] eq 'src' ? "$fam saddr" : "$fam daddr";
            $had_nontrivial_match = 1;
            push @exprs, "$field " . $neg . "\@$setname";
        } elsif ( $tok eq '--comment' ) {
            fatal_error "Missing argument for '--comment' in chain '$cname'" if $i >= @tokens;
            my $c = $tokens[$i++];
            $comment = $c unless length $comment;
        } elsif ( $tok eq '--dir' || $tok eq '--pol' ) {
            # Fallback if --dir/--pol appears outside -m policy
            $had_nontrivial_match = 1;
            my ( $pol, $dir ) = ( '', '' );
            if ( $tok eq '--dir' ) {
                fatal_error "Missing value for '--dir' in chain '$cname'" if $i >= @tokens;
                $dir = lc( $tokens[$i++] );
                if ( $i + 1 < @tokens && $tokens[$i] eq '--pol' ) {
                    $i++;
                    $pol = lc( $tokens[$i++] );
                }
            } else {
                fatal_error "Missing value for '--pol' in chain '$cname'" if $i >= @tokens;
                $pol = lc( $tokens[$i++] );
                if ( $i + 1 < @tokens && $tokens[$i] eq '--dir' ) {
                    $i++;
                    $dir = lc( $tokens[$i++] );
                }
            }
            $dir ||= 'in';
            if ( $pol eq 'ipsec' && $dir eq 'in' ) {
                push @exprs, 'meta ipsec exists';
            } elsif ( $pol eq 'ipsec' && $dir eq 'out' ) {
                push @exprs, 'rt ipsec exists';
            } elsif ( $pol eq 'none' && $dir eq 'in' ) {
                push @exprs, 'meta ipsec missing';
            } elsif ( $pol eq 'none' && $dir eq 'out' ) {
                push @exprs, 'rt ipsec missing';
            } else {
                fatal_error "Unsupported ipsec policy '--pol $pol --dir $dir' in chain '$cname' under BACKEND=nft";
            }
        } else {
            # Fail closed on ANY unrecognized flag OR bare non-flag token
            fatal_error "Unsupported or unparsed xtables match token '$tok' in chain '$cname' under BACKEND=nft";
        }
    }

    # Mandatory fail-closed invariant: never degrade a conditional rule into an unconditional verdict
    if ( $had_nontrivial_match && !@exprs ) {
        fatal_error "Fail-closed guard: rule in chain '$cname' had match criteria but produced zero nftables expressions";
    }

    # Translate target / verdict
    my @ttoks   = _tokenize($topts);
    my $verdict = '';

    if ( $target eq 'ACCEPT' ) {
        $verdict = 'accept';
    } elsif ( $target eq 'DROP' ) {
        $verdict = 'drop';
    } elsif ( $target eq 'RETURN' ) {
        $verdict = 'return';
    } elsif ( $target eq 'NOTRACK' ) {
        $verdict = 'notrack';
    } elsif ( $target eq 'REJECT' ) {
        my $with = '';
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $with = $ttoks[++$j] if $ttoks[$j] eq '--reject-with' && $j + 1 < @ttoks;
        }
        $verdict = $with && $REJECT_MAP{$with} ? $REJECT_MAP{$with} : 'reject';
    } elsif ( $target eq 'LOG' ) {
        my %LOG_LEVELS = (
            0 => 'emerg', 1 => 'alert', 2 => 'crit', 3 => 'err',
            4 => 'warn',  5 => 'notice', 6 => 'info', 7 => 'debug',
            warning => 'warn', error => 'err',
        );
        my ( $pfx, $lvl ) = ( '', '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $pfx = $ttoks[++$j] if $ttoks[$j] eq '--log-prefix' && $j + 1 < @ttoks;
            $lvl = $ttoks[++$j] if $ttoks[$j] eq '--log-level'  && $j + 1 < @ttoks;
        }
        $lvl = $LOG_LEVELS{ lc($lvl) } // lc($lvl) if length $lvl;
        $verdict = 'log';
        $verdict .= ' prefix ' . _nft_quote_str( $pfx, 'log prefix' ) if length $pfx;
        $verdict .= " level $lvl"                                     if length $lvl;
    } elsif ( $target eq 'NFLOG' ) {
        my ( $grp, $pfx, $snap, $qthresh ) = ( 0, '', '', '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $grp     = $ttoks[++$j] if $ttoks[$j] eq '--nflog-group'     && $j + 1 < @ttoks;
            $pfx     = $ttoks[++$j] if $ttoks[$j] eq '--nflog-prefix'    && $j + 1 < @ttoks;
            $snap    = $ttoks[++$j] if $ttoks[$j] eq '--nflog-size'      && $j + 1 < @ttoks;
            $qthresh = $ttoks[++$j] if $ttoks[$j] eq '--nflog-threshold' && $j + 1 < @ttoks;
        }
        $verdict = "log group $grp";
        $verdict .= ' prefix ' . _nft_quote_str( $pfx, 'nflog prefix' ) if length $pfx;
        $verdict .= " snaplen $snap"                                    if length $snap;
        $verdict .= " queue-threshold $qthresh"                         if length $qthresh;
    } elsif ( $target eq 'SNAT' || $target eq 'DNAT' ) {
        my $op = lc($target);
        my ( $to, @flags ) = ( '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( ( $ttoks[$j] eq '--to-source' || $ttoks[$j] eq '--to-destination' ) && $j + 1 < @ttoks ) {
                $to = $ttoks[++$j];
            } elsif ( $ttoks[$j] eq '--random' ) {
                push @flags, 'random';
            } elsif ( $ttoks[$j] eq '--random-fully' ) {
                push @flags, 'fully-random';
            } elsif ( $ttoks[$j] eq '--persistent' ) {
                push @flags, 'persistent';
            }
        }
        if ( length $to ) {
            # Convert port range separator : to - without corrupting bare IPv6 addresses
            if ( $family == F_IPV4 ) {
                $to =~ s/:(\d+):(\d+)$/:$1-$2/;
            } else {
                $to =~ s/\]:(\d+):(\d+)$/]:$1-$2/;
            }
            $verdict = "$op to $to";
            $verdict .= ' ' . join( ',', @flags ) if @flags;
        }
    } elsif ( $target eq 'MASQUERADE' ) {
        my ( $ports, @flags ) = ( '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--to-ports' && $j + 1 < @ttoks ) {
                $ports = $ttoks[++$j];
                $ports =~ s/:/-/g;
            } elsif ( $ttoks[$j] eq '--random' ) {
                push @flags, 'random';
            } elsif ( $ttoks[$j] eq '--persistent' ) {
                push @flags, 'persistent';
            }
        }
        $verdict = 'masquerade';
        $verdict .= " to :$ports"             if length $ports;
        $verdict .= ' ' . join( ',', @flags ) if @flags;
    } elsif ( $target eq 'REDIRECT' ) {
        my $ports = '';
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--to-ports' && $j + 1 < @ttoks ) {
                $ports = $ttoks[++$j];
                $ports =~ s/:/-/g;
            }
        }
        $verdict = length $ports ? "redirect to :$ports" : 'redirect';
    } elsif ( $target eq 'NETMAP' ) {
        my $to = '';
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $to = $ttoks[++$j] if $ttoks[$j] eq '--to' && $j + 1 < @ttoks;
        }
        if ( length $to ) {
            my $natop = ( $chainref && $chainref->{name} =~ /POSTROUTING/ ) ? 'snat' : 'dnat';
            $verdict = "$natop $fam prefix to $to";
        }
    } elsif ( $target eq 'TCPMSS' ) {
        my $mss = '';
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $mss = 'rt mtu'     if $ttoks[$j] eq '--clamp-mss-to-pmtu';
            $mss = $ttoks[++$j] if $ttoks[$j] eq '--set-mss' && $j + 1 < @ttoks;
        }
        $verdict = "tcp option maxseg size set $mss" if length $mss;
    } elsif ( $target eq 'MARK' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] =~ /^--(set-mark|set-xmark|and-mark|or-mark|xor-mark)$/ && $j + 1 < @ttoks ) {
                my $mode = $1;
                my $arg  = $ttoks[++$j];
                my ( $v, $m ) = split m{/}, $arg, 2;
                $verdict = _nft_mark_set( $mode, $v, $m, 'meta mark' );
            }
        }
    } elsif ( $target eq 'CONNMARK' ) {
        my ( $op, $mask ) = ( '', 0xffffffff );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--save-mark' ) {
                $op = 'save';
            } elsif ( $ttoks[$j] eq '--restore-mark' ) {
                $op = 'restore';
            } elsif ( $ttoks[$j] eq '--mask' && $j + 1 < @ttoks ) {
                $mask = _parse_num( $ttoks[++$j] );
            } elsif ( $ttoks[$j] =~ /^--(set-mark|set-xmark|and-mark|or-mark|xor-mark)$/ && $j + 1 < @ttoks ) {
                my $mode = $1;
                my $arg  = $ttoks[++$j];
                my ( $v, $m ) = split m{/}, $arg, 2;
                $verdict = _nft_mark_set( $mode, $v, $m, 'ct mark' );
            }
        }
        if ( $op eq 'save' || $op eq 'restore' ) {
            warning_message "CONNMARK --mask != 0xffffffff zeros bits outside mask in nftables single-register bitwise ops"
                if $mask != 0xffffffff;
            if ( $op eq 'save' ) {
                $verdict = $mask == 0xffffffff
                    ? 'ct mark set meta mark'
                    : sprintf( 'ct mark set meta mark & 0x%08x', $mask );
            } else {
                $verdict = $mask == 0xffffffff
                    ? 'meta mark set ct mark'
                    : sprintf( 'meta mark set ct mark & 0x%08x', $mask );
            }
        }
    } elsif ( $target eq 'SET' ) {
        my ( $op, $sname, $dir, $timeout ) = ( '', '', '', '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( ( $ttoks[$j] eq '--add-set' || $ttoks[$j] eq '--del-set' ) && $j + 2 < @ttoks ) {
                $op    = $ttoks[$j] eq '--add-set' ? 'add' : 'delete';
                $sname = _validate_nft_ident( $ttoks[++$j], "SET $ttoks[$j-1]" );
                $dir   = $ttoks[++$j];
            } elsif ( $ttoks[$j] eq '--timeout' && $j + 1 < @ttoks ) {
                $timeout = $ttoks[++$j];
                fatal_error "Invalid SET --timeout '$timeout' in chain '$cname'" unless $timeout =~ /^\d+$/;
            } elsif ( $ttoks[$j] eq '--exist' ) {
                # nftables add/update is idempotent; no extra keyword needed
            } else {
                fatal_error "Unsupported SET target option '$ttoks[$j]' in chain '$cname' under BACKEND=nft";
            }
        }
        if ( length $op && ( $dir eq 'src' || $dir eq 'dst' ) ) {
            my $field = $dir eq 'src' ? "$fam saddr" : "$fam daddr";
            my $tspec = ( $op eq 'add' && length $timeout && $timeout > 0 ) ? " timeout ${timeout}s" : '';
            $verdict  = "$op \@$sname { $field$tspec }";
        }
    } elsif ( $target eq 'TPROXY' ) {
        my ( $port, $ip, $mark ) = ( '', '', '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $port = $ttoks[++$j] if $ttoks[$j] eq '--on-port'     && $j + 1 < @ttoks;
            $ip   = $ttoks[++$j] if $ttoks[$j] eq '--on-ip'       && $j + 1 < @ttoks;
            $mark = $ttoks[++$j] if $ttoks[$j] eq '--tproxy-mark' && $j + 1 < @ttoks;
        }
        my $dest = length $ip ? ( $family == F_IPV6 ? "[$ip]:$port" : "$ip:$port" ) : ":$port";
        $verdict = "tproxy to $dest";
        if ( length $mark ) {
            my ( $v, $m ) = split m{/}, $mark, 2;
            $verdict .= ' ' . _nft_mark_set( 'set-mark', $v, $m, 'meta mark' );
        }
        $verdict .= ' accept';
    } elsif ( $target eq 'CT' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--helper' && $j + 1 < @ttoks ) {
                my $h = _validate_nft_ident( $ttoks[++$j], 'CT --helper' );
                $verdict = 'ct helper set ' . _nft_quote_str( $h, 'ct helper' );
            } elsif ( $ttoks[$j] eq '--notrack' ) {
                $verdict = 'notrack';
            } elsif ( $ttoks[$j] eq '--ctevents' || $ttoks[$j] eq '--expevents' ) {
                fatal_error "CT $ttoks[$j] is not supported under BACKEND=nft";
            } else {
                fatal_error "Unsupported CT target option '$ttoks[$j]' in chain '$cname' under BACKEND=nft";
            }
        }
    } elsif ( $target eq 'NFT' ) {
        if ( $topts =~ /[\x00-\x1f\x7f]/ ) {
            fatal_error "Control character or newline rejected in NFT target in chain '$cname'";
        }
        $verdict = $topts;
    } elsif ( $target eq 'SECMARK' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--selctx' && $j + 1 < @ttoks ) {
                ( my $ctx = $ttoks[++$j] ) =~ s/[^A-Za-z0-9_]/_/g;
                $verdict = qq(meta secmark set "sm_$ctx");
            }
        }
    } elsif ( $target eq 'CONNSECMARK' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $verdict = 'ct secmark set meta secmark' if $ttoks[$j] eq '--save';
            $verdict = 'meta secmark set ct secmark' if $ttoks[$j] eq '--restore';
        }
    } elsif ( $target eq 'NFQUEUE' ) {
        my $num = 0;
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $num = $ttoks[++$j] if ( $ttoks[$j] eq '--queue-num' || $ttoks[$j] eq '--queue-balance' ) && $j + 1 < @ttoks;
        }
        $num =~ s/:/-/g;
        $verdict = "queue num $num";
    } elsif ( length $target ) {
        my $verb = ( $jump && ( $jump eq 'goto' || $jump eq 'g' ) ) ? 'goto' : 'jump';
        $verdict = "$verb " . nft_chain_name( $table, $target );
    }

    # Fail closed if a non-empty target produced no verdict (prevents silent no-op rules)
    if ( length $target && !length $verdict ) {
        fatal_error "Unsupported or incomplete target '$target $topts' in chain '$cname' under BACKEND=nft";
    }

    return undef unless @exprs || length $verdict;
    push @exprs, 'counter' if ( $config{NFT_COUNTERS} // 1 );
    push @exprs, $verdict if length $verdict;

    my $rule = join( ' ', @exprs );
    if ( length $comment ) {
        $rule .= ' comment ' . _nft_quote_str( $comment, 'rule comment' );
    }

    return $rule;
}

#
# Helper: emit a single chain's rules using FD 3 CAT_MODE/CMD_MODE streaming
#
sub _emit_chain_rules( $$$$$ ) {
    my ( $table, $chainref, $family, $cb, $preview ) = @_;

    for my $irule ( @{ $chainref->{rules} } ) {
        my $indent = '    ' x ( $irule->{cmdlevel} // 0 );
        if ( $irule->{cmd} ) {
            if ( $preview ) {
                $cb->{emit_cat}->( "        # CMD_MODE: $irule->{cmd}" );
            } else {
                # CMD_MODE shell control-flow line
                $cb->{ensure_cmd}->();
                $cb->{emit_cmd}->( $indent . $irule->{cmd} );
            }
            next;
        }

        my $rule = translate_irule( $chainref, $irule, $family, $table );
        next unless defined $rule;

        # Chains.pm CMD_MODE constant is numeric 2
        if ( $irule->{mode} && $irule->{mode} == 2 ) {
            if ( $preview ) {
                $cb->{emit_cat}->( "        $rule" );
            } else {
                $cb->{ensure_cmd}->();
                my $esc = _escape_for_cmd_echo($rule);
                $cb->{emit_cmd}->( $indent . qq(echo "        $esc" >&3) );
            }
        } else {
            $cb->{ensure_cat}->();
            my $out = $preview ? $rule : _escape_for_shell_heredoc($rule);
            $cb->{emit_cat}->( "        $out" );
        }
    }
}

#
# Core ruleset serializer shared by create_nft_load, preview_nft_load, create_nft_stop_load
#
sub _serialize_nft_tables( $$$$$;$$ ) {
    my ( $family, $chain_table, $valid_tables, $builtins, $cb, $preview, $is_stop ) = @_;
    $preview ||= 0;
    $is_stop ||= 0;
    my $fam   = nft_family($family);
    my $atype = $family == F_IPV4 ? 'ipv4_addr' : 'ipv6_addr';

    # Pre-scan rules for referenced sets, dynamic hashlimit sets, ct helpers, and secmark objects
    my ( %sets, %dynamic_sets, %hl_sets, %helpers, %secmarks );
    my $has_dynamic = exists $chain_table->{filter}{dynamic} && $chain_table->{filter}{dynamic}{referenced};

    for my $table ( @$valid_tables ) {
        next unless exists $chain_table->{$table};
        for my $cname ( keys %{ $chain_table->{$table} } ) {
            my $cref = $chain_table->{$table}{$cname};
            next unless $cref->{builtin} || $cref->{referenced};
            for my $irule ( @{ $cref->{rules} } ) {
                next unless ref($irule) eq 'HASH';
                my $t  = $irule->{target}     // '';
                my $to = $irule->{targetopts} // '';
                if ( $t eq 'CT' && $to =~ /--helper\s+(\S+)/ ) {
                    $helpers{ _validate_nft_ident( $1, 'CT --helper' ) } = 1;
                } elsif ( $t eq 'SECMARK' && $to =~ /--selctx\s+(\S+)/ ) {
                    my $ctx = $1;
                    fatal_error "Control character or newline rejected in SECMARK context"
                        if $ctx =~ /[\x00-\x1f\x7f]/;
                    ( my $id = $ctx ) =~ s/[^A-Za-z0-9_]/_/g;
                    $secmarks{"sm_$id"} = $ctx;
                } elsif ( $t eq 'SET' && $to =~ /--(?:add|del)-set\s+(\S+)/ ) {
                    my $sn = _validate_nft_ident( $1, 'SET target' );
                    $sets{$sn}         = 1;
                    $dynamic_sets{$sn} = 1;
                }
                if ( ref( $irule->{matches} ) eq 'ARRAY' ) {
                    for my $mkey ( @{ $irule->{matches} } ) {
                        my $mv = $irule->{$mkey};
                        next unless defined $mv;
                        my @entries = ref($mv) eq 'ARRAY' ? @$mv : ($mv);
                        if ( $mkey eq 'set' ) {
                            for my $entry ( @entries ) {
                                $sets{ _validate_nft_ident( $1, '--match-set' ) } = 1
                                    if defined $entry && $entry =~ /--match-set\s+(\S+)/;
                            }
                        } elsif ( $mkey =~ /^set\s+--match-set$/ ) {
                            for my $entry ( @entries ) {
                                $sets{ _validate_nft_ident( $1, 'set --match-set' ) } = 1
                                    if defined $entry && $entry =~ /^\s*(\S+)/;
                            }
                        } elsif ( $mkey eq 'hashlimit' ) {
                            for my $entry ( @entries ) {
                                next unless defined $entry;
                                if ( $entry =~ /--hashlimit-mode\s+(srcip|dstip)\b/i ) {
                                    my $hn = ( $entry =~ /--hashlimit-name\s+(\S+)/ ) ? $1 : 'default';
                                    my $ex = 60;
                                    if ( $entry =~ /--hashlimit-htable-expire\s+(\d+)/ ) {
                                        $ex = int( ( $1 + 999 ) / 1000 ) || 1;
                                    }
                                    $hl_sets{ _hl_set_name($hn) } = $ex;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    $cb->{ensure_cat}->();
    $cb->{emit_cat}->( "add table $fam shorewall" );
    $cb->{emit_cat}->( "delete table $fam shorewall" );
    $cb->{emit_cat}->( "table $fam shorewall {" );
    $cb->{emit_cat}->( "    chain shorewall_started { }" ) unless $is_stop;

    if ( $has_dynamic ) {
        for my $vmap ( qw( dynamic_src_vmap dynamic_dst_vmap ) ) {
            $cb->{emit_cat}->(
                "    map $vmap {",
                "        type $atype : verdict",
                "        flags interval, timeout",
                "    }",
            );
        }
    }

    for my $sname ( sort keys %sets ) {
        if ( $dynamic_sets{$sname} ) {
            $cb->{emit_cat}->(
                "    set $sname {",
                "        type $atype",
                "        flags dynamic, timeout",
                "    }",
            );
        } else {
            $cb->{emit_cat}->(
                "    set $sname {",
                "        type $atype",
                "        flags interval",
                "        auto-merge",
                "    }",
            );
        }
    }

    for my $hls ( sort keys %hl_sets ) {
        $cb->{emit_cat}->(
            "    set $hls {",
            "        type $atype",
            "        flags dynamic",
            "        timeout $hl_sets{$hls}s",
            "    }",
        );
    }

    for my $hname ( sort keys %helpers ) {
        my $hq = _nft_quote_str( $hname, 'ct helper' );
        $cb->{emit_cat}->(
            "    ct helper $hname {",
            "        type $hq protocol tcp",
            "    }",
        );
    }

    for my $smname ( sort keys %secmarks ) {
        my $sq = _nft_quote_str( $secmarks{$smname}, 'secmark' );
        $cb->{emit_cat}->(
            "    secmark $smname {",
            "        $sq",
            "    }",
        );
    }

    my %seen_nft_names;

    for my $table ( @$valid_tables ) {
        next unless exists $chain_table->{$table};

        my @chains;
        # Builtin base chains (conditional emission for raw/mangle/nat)
        for my $chain ( @$builtins ) {
            my $chainref = $chain_table->{$table}{$chain};
            next unless $chainref;
            next if $table ne 'filter' && !@{ $chainref->{rules} };
            push @chains, $chainref;
        }

        # Referenced user chains
        for my $chain ( sort keys %{ $chain_table->{$table} } ) {
            my $chainref = $chain_table->{$table}{$chain};
            next if $chainref->{builtin};
            next unless $chainref->{referenced};
            push @chains, $chainref;
        }

        for my $chainref ( @chains ) {
            my $nft_name = nft_chain_name( $table, $chainref->{name} );
            my $orig_id  = "$table:$chainref->{name}";
            if ( exists $seen_nft_names{$nft_name} && $seen_nft_names{$nft_name} ne $orig_id ) {
                fatal_error "nftables chain name collision: '$seen_nft_names{$nft_name}' and '$orig_id' both map to '$nft_name'";
            }
            $seen_nft_names{$nft_name} = $orig_id;

            $cb->{ensure_cat}->();
            $cb->{emit_cat}->( "    chain $nft_name {" );
            if ( $chainref->{builtin} ) {
                my $hook = nft_base_chain_hook( $table, $chainref->{name}, $chainref->{policy} );
                $cb->{emit_cat}->( "        $hook" ) if defined $hook;
            }
            if ( $table eq 'filter' && $chainref->{name} eq 'dynamic' ) {
                $cb->{emit_cat}->( "        $fam saddr vmap \@dynamic_src_vmap" );
                $cb->{emit_cat}->( "        $fam daddr vmap \@dynamic_dst_vmap" );
            }
            _emit_chain_rules( $table, $chainref, $family, $cb, $preview );
            $cb->{ensure_cat}->();
            $cb->{emit_cat}->( "    }" );
        }
    }

    $cb->{ensure_cat}->();
    $cb->{emit_cat}->( "}" );
}

#
# Entry point 1: create_netfilter_load() dispatch when BACKEND=nft
#
sub create_nft_load( $$$$$$ ) {
    my ( $test, $family, $chain_table, $valid_tables, $builtins, $cb ) = @_;

    $cb->{emit_sh}->(
        '#',
        '# Create the input to nft -f and apply atomically',
        '#',
        'setup_netfilter()',
        '{',
    );
    $cb->{push_indent}->() if $cb->{push_indent};
    $cb->{emit_sh}->(
        'local nft_input="${VARDIR}/.nft-input"',
        'local _old_umask',
        '_old_umask=$(umask)',
        'umask 077',
        '',
        'progress_message2 "Preparing nftables input..."',
        '',
        'exec 3>"${nft_input}"',
    );

    $cb->{enter_cat}->();

    unless ( $test ) {
        my $date = compiletime();
        $cb->{emit_cat}->( '#' );
        $cb->{emit_cat}->( "# Generated by Shorewall $globals{VERSION} (nftables backend) - $date" );
        $cb->{emit_cat}->( '#' );
    }

    _serialize_nft_tables( $family, $chain_table, $valid_tables, $builtins, $cb, 0 );

    $cb->{enter_cmd}->();
    $cb->{emit_sh}->(
        'if [ -s "${VARDIR}/.nft-dynamic-state" ]; then',
        '    cat "${VARDIR}/.nft-dynamic-state" >&3',
        'fi',
        'if [ -s "${VARDIR}/.nft-saved-sets" ]; then',
        '    cat "${VARDIR}/.nft-saved-sets" >&3',
        'fi',
        'exec 3>&-',
        'umask "$_old_umask"',
        '',
        'progress_message2 "Loading nftables ruleset..."',
        'if ! ${NFT:-nft} -f "${nft_input}"; then',
        '    fatal_error "Failed to load nftables ruleset (${nft_input})"',
        'fi',
        'if [ -z "${g_tentative:-}" ]; then',
        '    (umask 077; cp -f "${nft_input}" "${VARDIR}/.last_good.nft")',
        'fi',
    );
    $cb->{pop_indent}->() if $cb->{pop_indent};
    $cb->{emit_sh}->( '}' );
}

#
# Entry point 2: preview_netfilter_load() dispatch when BACKEND=nft
#
sub preview_nft_load( $$$$$ ) {
    my ( $family, $chain_table, $valid_tables, $builtins, $cb ) = @_;

    my $ver  = $globals{VERSION} // $VERSION;
    my $date = compiletime()     // '';
    $cb->{emit_cat}->( '#', "# Generated by Shorewall $ver (nftables backend) - $date", '#' );

    _serialize_nft_tables( $family, $chain_table, $valid_tables, $builtins, $cb, 1 );
}

#
# Entry point 3: create_stop_load() dispatch when BACKEND=nft
#
sub create_nft_stop_load( $$$$$$ ) {
    my ( $test, $family, $chain_table, $valid_tables, $builtins, $cb ) = @_;

    $cb->{emit_sh}->(
        '',
        'progress_message2 "Preparing nftables stop input..."',
        '_old_umask=$(umask)',
        'umask 077',
        'exec 3>"${VARDIR}/.nft-stop-input"',
    );

    $cb->{enter_cat}->();

    unless ( $test ) {
        my $date = compiletime();
        $cb->{emit_cat}->( '#' );
        $cb->{emit_cat}->( "# Generated by Shorewall $globals{VERSION} (nftables stop) - $date" );
        $cb->{emit_cat}->( '#' );
    }

    _serialize_nft_tables( $family, $chain_table, $valid_tables, $builtins, $cb, 0, 1 );

    $cb->{enter_cmd}->();
    $cb->{emit_sh}->(
        'exec 3>&-',
        'umask "$_old_umask"',
        'if ! ${NFT:-nft} -f "${VARDIR}/.nft-stop-input"; then',
        '    error_message "ERROR: Failed to load nftables stop ruleset"',
        'fi',
    );
}

1;
