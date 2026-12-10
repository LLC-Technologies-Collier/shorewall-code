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

our $VERSION = '6.0.0';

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
    return qq("$if");
}

#
# Helper: convert xtables MARK/CONNMARK val/mask using precomputed inverted 32-bit mask
# (nftables has no unary bitwise NOT '~' operator)
#
sub _nft_mark_set( $$$ ) {
    my ( $mode, $val_str, $mask_str ) = @_;
    my $val  = _parse_num($val_str);
    my $mask = defined $mask_str ? _parse_num($mask_str) : 0xffffffff;

    if ( $mode eq 'set-mark' ) {
        if ( $mask == 0xffffffff ) {
            return sprintf( 'meta mark set 0x%08x', $val );
        }
        my $inv    = ( ~$mask ) & 0xffffffff;
        my $masked = $val & $mask;
        return sprintf( 'meta mark set meta mark & 0x%08x | 0x%08x', $inv, $masked );
    } elsif ( $mode eq 'set-xmark' ) {
        my $inv = ( ~$mask ) & 0xffffffff;
        return sprintf( 'meta mark set meta mark & 0x%08x ^ 0x%08x', $inv, $val );
    } elsif ( $mode eq 'and-mark' ) {
        return sprintf( 'meta mark set meta mark & 0x%08x', $val );
    } elsif ( $mode eq 'or-mark' ) {
        return sprintf( 'meta mark set meta mark | 0x%08x', $val );
    } elsif ( $mode eq 'xor-mark' ) {
        return sprintf( 'meta mark set meta mark ^ 0x%08x', $val );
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
# Translate a single Shorewall::Chains irule hashref into an nftables rule string.
# Returns undef if the irule is a pure comment or empty.
#
sub translate_irule( $$$$ ) {
    my ( $chainref, $irule, $family, $table ) = @_;

    return undef unless ref($irule) eq 'HASH';

    my $fam     = nft_family($family);
    my $target  = $irule->{target}     // '';
    my $topts   = $irule->{targetopts} // '';
    my $jump    = $irule->{jump}       // '';
    my $comment = $irule->{comment}    // '';

    # Build match token list from either Chains.pm irule ARRAYREF or plain string
    my @tokens;
    if ( ref( $irule->{matches} ) eq 'ARRAY' ) {
        my %seen_idx;
        for my $opt ( @{ $irule->{matches} } ) {
            next if $opt eq 'target' || $opt eq 'targetopts' || $opt eq 'jump' || $opt eq 'comment' || $opt eq 'mode' || $opt eq 'cmd' || $opt eq 'cmdlevel' || $opt eq 'complex';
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
                # Module match (leave any leading '!' inside _tokenize($v) so it precedes the module option)
                push @tokens, '-m', $opt, _tokenize($v);
            }
        }
    } else {
        @tokens = _tokenize( $irule->{matches} // '' );
    }
    my @exprs;
    my $proto  = '';
    my $i      = 0;

    while ( $i < @tokens ) {
        my $neg = '';
        if ( $tokens[$i] eq '!' ) {
            $neg = '!= ';
            $i++;
            last if $i >= @tokens;
        }

        my $tok = $tokens[$i++];

        if ( $tok eq '-i' || $tok eq '--in-interface' ) {
            my $v = $tokens[$i++];
            push @exprs, 'iifname ' . $neg . _nft_ifname($v);
        } elsif ( $tok eq '-o' || $tok eq '--out-interface' ) {
            my $v = $tokens[$i++];
            push @exprs, 'oifname ' . $neg . _nft_ifname($v);
        } elsif ( $tok eq '-s' || $tok eq '--source' ) {
            my $v = $tokens[$i++];
            next if !$neg && ( $v eq '0.0.0.0/0' || $v eq '::/0' );
            push @exprs, "$fam saddr " . $neg . $v;
        } elsif ( $tok eq '-d' || $tok eq '--destination' ) {
            my $v = $tokens[$i++];
            next if !$neg && ( $v eq '0.0.0.0/0' || $v eq '::/0' );
            push @exprs, "$fam daddr " . $neg . $v;
        } elsif ( $tok eq '-p' || $tok eq '--protocol' ) {
            my $v = lc( $tokens[$i++] );
            next if !$neg && $v eq 'all';
            $v = 'icmpv6' if $v eq 'ipv6-icmp' || $v eq '58';
            $v = 'icmp'   if $v eq '1';
            $v = 'tcp'    if $v eq '6';
            $v = 'udp'    if $v eq '17';
            $proto = $v unless $neg;
            push @exprs, "meta l4proto " . $neg . $v;
        } elsif ( $tok eq '--sport' || $tok eq '--source-port' || $tok eq '--sports' || $tok eq '--source-ports' ) {
            my $v = $tokens[$i++];
            my $p = $proto || 'th';
            push @exprs, "$p sport " . $neg . _nft_ports($v);
        } elsif ( $tok eq '--dport' || $tok eq '--destination-port' || $tok eq '--dports' || $tok eq '--destination-ports' ) {
            my $v = $tokens[$i++];
            my $p = $proto || 'th';
            push @exprs, "$p dport " . $neg . _nft_ports($v);
        } elsif ( $tok eq '--syn' ) {
            push @exprs, ( $neg ? 'tcp flags & (fin|syn|rst|ack) != syn' : 'tcp flags & (fin|syn|rst|ack) == syn' );
        } elsif ( $tok eq '--tcp-flags' ) {
            my $mask = lc( $tokens[$i++] );
            my $comp = lc( $tokens[$i++] );
            $mask =~ s/all/fin,syn,rst,psh,ack,urg/g;
            $comp =~ s/all/fin,syn,rst,psh,ack,urg/g;
            $mask =~ s/,/|/g;
            $comp =~ s/,/|/g;
            my $op = $neg ? '!=' : '==';
            $comp = '0x0' if $comp eq 'none';
            push @exprs, "tcp flags & ($mask) $op $comp";
        } elsif ( $tok eq '--icmp-type' ) {
            my $v = $tokens[$i++];
            if ( $v =~ m{^(\d+)/(\d+)$} ) {
                fatal_error "Negated ICMP type/code ($v) is not supported under BACKEND=nft" if $neg;
                push @exprs, "icmp type $1 icmp code $2";
            } else {
                push @exprs, "icmp type " . $neg . $v;
            }
        } elsif ( $tok eq '--icmpv6-type' ) {
            my %ICMPV6_MAP = (
                'neighbor-solicitation'  => 'nd-neighbor-solicit',
                'neighbor-advertisement' => 'nd-neighbor-advert',
                'router-solicitation'    => 'nd-router-solicit',
                'router-advertisement'   => 'nd-router-advert',
            );
            my $v = $tokens[$i++];
            $v = $ICMPV6_MAP{ lc($v) } // $v;
            if ( $v =~ m{^(\d+)/(\d+)$} ) {
                fatal_error "Negated ICMPv6 type/code ($v) is not supported under BACKEND=nft" if $neg;
                push @exprs, "icmpv6 type $1 icmpv6 code $2";
            } else {
                push @exprs, "icmpv6 type " . $neg . $v;
            }
        } elsif ( $tok eq '-m' || $tok eq '--match' ) {
            my $mod = $tokens[$i++];
            # Module-specific options are handled in subsequent iterations
            if ( $mod eq 'rpfilter' ) {
                my $loose = 0;
                if ( $i < @tokens && $tokens[$i] eq '--loose' ) {
                    $loose = 1;
                    $i++;
                }
                push @exprs, $loose ? 'fib saddr oif exists' : 'fib saddr . iif oif exists';
            }
        } elsif ( $tok eq '--ctstate' || $tok eq '--state' ) {
            my $v = lc( $tokens[$i++] );
            push @exprs, "ct state " . $neg . $v;
        } elsif ( $tok eq '--src-range' ) {
            my $v = $tokens[$i++];
            push @exprs, "$fam saddr " . $neg . $v;
        } elsif ( $tok eq '--dst-range' ) {
            my $v = $tokens[$i++];
            push @exprs, "$fam daddr " . $neg . $v;
        } elsif ( $tok eq '--src-type' ) {
            my $v = lc( $tokens[$i++] );
            push @exprs, "fib saddr type " . $neg . $v;
        } elsif ( $tok eq '--dst-type' ) {
            my $v = lc( $tokens[$i++] );
            push @exprs, "fib daddr type " . $neg . $v;
        } elsif ( $tok eq '--uid-owner' ) {
            my $v = $tokens[$i++];
            push @exprs, "meta skuid " . $neg . $v;
        } elsif ( $tok eq '--gid-owner' ) {
            my $v = $tokens[$i++];
            push @exprs, "meta skgid " . $neg . $v;
        } elsif ( $tok eq '--connlimit-above' ) {
            my $v = $tokens[$i++];
            push @exprs, "ct count over $v";
        } elsif ( $tok eq '--hashlimit-upto' ) {
            my $v = $tokens[$i++];
            $v =~ s{/sec$}{/second};
            $v =~ s{/min$}{/minute};
            $v =~ s{/hr$}{/hour};
            push @exprs, "limit rate $v";
        } elsif ( $tok eq '--hashlimit-burst' ) {
            my $b = $tokens[$i++];
            if ( @exprs && $exprs[-1] =~ /^limit rate / ) {
                $exprs[-1] .= " burst $b packets";
            }
        } elsif ( $tok eq '--hashlimit-name' || $tok eq '--hashlimit-mode' || $tok eq '--hashlimit-htable-expire' ) {
            $i++; # consumed by hashlimit metadata
        } elsif ( $tok eq '--limit' ) {
            my $v = $tokens[$i++];
            $v =~ s{/sec$}{/second};
            $v =~ s{/min$}{/minute};
            $v =~ s{/hr$}{/hour};
            my $burst = '';
            if ( $i + 1 < @tokens && $tokens[$i] eq '--limit-burst' ) {
                $i++;
                $burst = " burst $tokens[$i++] packets";
            }
            push @exprs, "limit rate $v$burst";
        } elsif ( $tok eq '--mark' ) {
            my $v = $tokens[$i++];
            if ( $v =~ m{^([^/]+)/(.+)$} ) {
                my $op = $neg ? '!=' : '==';
                push @exprs, "meta mark & $2 $op $1";
            } else {
                push @exprs, "meta mark " . $neg . $v;
            }
        } elsif ( $tok eq '--mac-source' ) {
            my $v = $tokens[$i++];
            push @exprs, "ether saddr " . $neg . $v;
        } elsif ( $tok eq '--match-set' ) {
            my $setname = $tokens[$i++];
            my $dirs    = $tokens[$i++];
            my @d = split /,/, $dirs;
            my $field = $d[0] eq 'src' ? "$fam saddr" : "$fam daddr";
            push @exprs, "$field " . $neg . "\@$setname";
        } elsif ( $tok eq '--comment' ) {
            $comment = $tokens[$i++] unless length $comment;
        } elsif ( $tok eq '--dir' ) {
            my $dir = $tokens[$i++];
            if ( $i + 1 < @tokens && $tokens[$i] eq '--pol' ) {
                $i++;
                my $pol = $tokens[$i++];
                if ( $pol eq 'ipsec' ) {
                    push @exprs, ( $dir eq 'out' ? 'rt ipsec exists' : 'meta ipsec exists' );
                }
            }
        } elsif ( $tok eq '--pol' ) {
            my $v = $tokens[$i++];
            push @exprs, 'meta ipsec exists' if $v eq 'ipsec';
        } elsif ( $tok =~ /^-/ ) {
            my $cname = $chainref ? $chainref->{name} : 'unknown';
            fatal_error "Unsupported xtables match option '$tok' in chain '$cname' under BACKEND=nft";
        }
    }

    # Translate target / verdict
    my @ttoks = _tokenize($topts);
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
        $verdict .= qq( prefix "$pfx") if length $pfx;
        $verdict .= " level $lvl"      if length $lvl;
    } elsif ( $target eq 'NFLOG' ) {
        my ( $grp, $pfx, $snap, $qthresh ) = ( 0, '', '', '' );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $grp     = $ttoks[++$j] if $ttoks[$j] eq '--nflog-group'     && $j + 1 < @ttoks;
            $pfx     = $ttoks[++$j] if $ttoks[$j] eq '--nflog-prefix'    && $j + 1 < @ttoks;
            $snap    = $ttoks[++$j] if $ttoks[$j] eq '--nflog-size'      && $j + 1 < @ttoks;
            $qthresh = $ttoks[++$j] if $ttoks[$j] eq '--nflog-threshold' && $j + 1 < @ttoks;
        }
        $verdict = "log group $grp";
        $verdict .= qq( prefix "$pfx")          if length $pfx;
        $verdict .= " snaplen $snap"            if length $snap;
        $verdict .= " queue-threshold $qthresh" if length $qthresh;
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
        # Convert port range separator : to - without corrupting bare IPv6 addresses
        if ( $family == F_IPV4 ) {
            $to =~ s/:(\d+):(\d+)$/:$1-$2/;
        } else {
            $to =~ s/\]:(\d+):(\d+)$/]:$1-$2/;
        }
        $verdict = "$op to $to";
        $verdict .= ' ' . join( ',', @flags ) if @flags;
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
        my $natop = ( $chainref && $chainref->{name} =~ /POSTROUTING/ ) ? 'snat' : 'dnat';
        $verdict = "$natop $fam prefix to $to";
    } elsif ( $target eq 'TCPMSS' ) {
        my $mss = '';
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $mss = 'rt mtu'      if $ttoks[$j] eq '--clamp-mss-to-pmtu';
            $mss = $ttoks[++$j]  if $ttoks[$j] eq '--set-mss' && $j + 1 < @ttoks;
        }
        $verdict = "tcp option maxseg size set $mss" if length $mss;
    } elsif ( $target eq 'MARK' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] =~ /^--(set-mark|set-xmark|and-mark|or-mark|xor-mark)$/ && $j + 1 < @ttoks ) {
                my $mode = $1;
                my $arg  = $ttoks[++$j];
                my ( $v, $m ) = split m{/}, $arg, 2;
                $verdict = _nft_mark_set( $mode, $v, $m );
            }
        }
    } elsif ( $target eq 'CONNMARK' ) {
        my ( $op, $mask ) = ( '', 0xffffffff );
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            $op   = 'save'                if $ttoks[$j] eq '--save-mark';
            $op   = 'restore'             if $ttoks[$j] eq '--restore-mark';
            $mask = _parse_num($ttoks[++$j]) if $ttoks[$j] eq '--mask' && $j + 1 < @ttoks;
        }
        warning_message "CONNMARK --mask != 0xffffffff zeros bits outside mask in nftables single-register bitwise ops"
            if $mask != 0xffffffff;
        if ( $op eq 'save' ) {
            $verdict = $mask == 0xffffffff
                ? 'ct mark set meta mark'
                : sprintf( 'ct mark set meta mark & 0x%08x', $mask );
        } elsif ( $op eq 'restore' ) {
            $verdict = $mask == 0xffffffff
                ? 'meta mark set ct mark'
                : sprintf( 'meta mark set ct mark & 0x%08x', $mask );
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
            $verdict .= ' ' . _nft_mark_set( 'set-mark', $v, $m );
        }
        $verdict .= ' accept';
    } elsif ( $target eq 'CT' ) {
        for ( my $j = 0; $j < @ttoks; $j++ ) {
            if ( $ttoks[$j] eq '--helper' && $j + 1 < @ttoks ) {
                my $h = $ttoks[++$j];
                $verdict = qq(ct helper set "$h");
            } elsif ( $ttoks[$j] eq '--notrack' ) {
                $verdict = 'notrack';
            } elsif ( $ttoks[$j] eq '--ctevents' || $ttoks[$j] eq '--expevents' ) {
                fatal_error "CT $ttoks[$j] is not supported under BACKEND=nft";
            }
        }
    } elsif ( $target eq 'NFT' ) {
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

    return undef unless @exprs || length $verdict;
    push @exprs, 'counter' if ( $config{NFT_COUNTERS} // 1 );
    push @exprs, $verdict if length $verdict;

    my $rule = join( ' ', @exprs );
    if ( length $comment ) {
        my $c = $comment;
        $c =~ s/"/\\"/g;
        $rule .= qq( comment "$c");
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
            $cb->{ensure_cmd}->();
            ( my $esc = $rule ) =~ s/"/\\"/g;
            $cb->{emit_cmd}->( $indent . qq(echo "        $esc" >&3) );
        } else {
            $cb->{ensure_cat}->();
            $cb->{emit_cat}->( "        $rule" );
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

    # Pre-scan rules for referenced sets, ct helpers, and secmark objects
    my ( %sets, %helpers, %secmarks );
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
                    $helpers{$1} = 1;
                } elsif ( $t eq 'SECMARK' && $to =~ /--selctx\s+(\S+)/ ) {
                    my $ctx = $1;
                    ( my $id = $ctx ) =~ s/[^A-Za-z0-9_]/_/g;
                    $secmarks{"sm_$id"} = $ctx;
                }
                if ( ref( $irule->{matches} ) eq 'ARRAY' && exists $irule->{set} ) {
                    my $sv = $irule->{set};
                    for my $entry ( ref($sv) eq 'ARRAY' ? @$sv : ($sv) ) {
                        $sets{$1} = 1 if defined $entry && $entry =~ /--match-set\s+(\S+)/;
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
        $cb->{emit_cat}->(
            "    set $sname {",
            "        type $atype",
            "        flags interval",
            "        auto-merge",
            "    }",
        );
    }

    for my $hname ( sort keys %helpers ) {
        $cb->{emit_cat}->(
            "    ct helper $hname {",
            "        type \"$hname\" protocol tcp",
            "    }",
        );
    }

    for my $smname ( sort keys %secmarks ) {
        $cb->{emit_cat}->(
            "    secmark $smname {",
            "        \"$secmarks{$smname}\"",
            "    }",
        );
    }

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

        # Referenced user chains (suppress legacy xtables DOCKER* chains)
        for my $chain ( sort keys %{ $chain_table->{$table} } ) {
            my $chainref = $chain_table->{$table}{$chain};
            next if $chainref->{builtin};
            next unless $chainref->{referenced};
            next if $chainref->{name} =~ /^DOCKER/;
            push @chains, $chainref;
        }

        for my $chainref ( @chains ) {
            my $nft_name = nft_chain_name( $table, $chainref->{name} );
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

    my $fam = nft_family($family);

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
        'exec 3>&-',
        '',
        'progress_message2 "Loading nftables ruleset..."',
        'if ! ${NFT:-nft} -f "${nft_input}"; then',
        '    fatal_error "Failed to load nftables ruleset (${nft_input})"',
        'fi',
        '[ -z "${g_tentative:-}" ] && cp -f "${nft_input}" "${VARDIR}/.last_good.nft"',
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
        'if ! ${NFT:-nft} -f "${VARDIR}/.nft-stop-input"; then',
        '    error_message "ERROR: Failed to load nftables stop ruleset"',
        'fi',
    );
}

1;
