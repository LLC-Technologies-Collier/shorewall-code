---
name: shorewall-debian-maintainer
description: >-
  Maintain, build, test, and update the Debian src:shorewall 6.0 (+nftables
  -xtables) multi-component package on salsa.debian.org/cjac/shorewall
  (branch debian/6.0) from upstream LLC-Technologies-Collier/shorewall-code.
---

# Shorewall 6.0 Debian Maintainer Skill

## 1. Repository & Branch Layout (DEP-14)
* **Upstream:** `https://github.com/LLC-Technologies-Collier/shorewall-code` (branch `6.0`)
* **Debian Packaging:** `https://salsa.debian.org/cjac/shorewall` (forked from `shorewall-team/shorewall`)
  * `upstream/latest` — upstream 6.0 snapshot (tagged `upstream/<ver>`, e.g. `upstream/6.0.0_alpha1`)
  * `debian/6.0` — Debian 6.0 packaging branch (merges `upstream/latest`)
* **Binary Packages (7 total from 1 source):**
  `shorewall`, `shorewall-core`, `shorewall6`, `shorewall-lite`, `shorewall6-lite`, `shorewall-init`, `shorewall-doc`.

## 2. Non-Negotiable Guardrails
1. **Fix upstream bugs upstream** in `shorewall-code` (`6.0`) rather than accumulating `debian/patches/`.
2. **Never embed Salsa tokens** in `.git/config` or remote URLs; pass ephemerally via `git -c "http.extraHeader=Authorization: Basic ..." push`.
3. **Never upload to Debian FTP (`dput`)** without explicit approval; target `UNRELEASED` or `experimental` in coordination with `team+shorewall@tracker.debian.org`.
4. **Sanitize Perl `local::lib` before building:** always `unset PERL_MM_OPT PERL_MB_OPT PERL_LOCAL_LIB_ROOT PERL5LIB` before `dpkg-buildpackage`.

## 3. Syncing Upstream 6.0 -> Debian Packaging
1. Verify upstream tests pass: `bash Shorewall/test-nft-suite.sh` (`perl -c`, `sh -n`, IPv4/IPv6 `compiler.pl --preview` + `unshare -Urn nft -c -f`, live netns load/`shorewall_started`/clear, live timed+CIDR `dynamic_src_vmap` POSIX `awk` reload preservation).
2. Check out `upstream/latest`, sync `shorewall/Perl/Shorewall/`, `shorewall/Perl/lib.runtime`, `shorewall/lib.cli-std`, `shorewall-core/lib.{core,common,cli}`, `shorewall-core/shorewallrc.debian.systemd`, `shorewall{,6}-lite/shorecap`, and all 5 `.service.debian` units.
3. Commit on `upstream/latest`, tag `upstream/<ver>`, merge into `debian/6.0`, and push `upstream/latest`, `debian/6.0`, and tag.

## 4. Packaging & Cutover Invariants
* **`debian/control`:** `Depends: nftables (>= 0.9.8)` across all 6 runtime packages; transitional `Recommends: iptables` and `Breaks: << 6.0~` on `shorewall-core`; `shorewall-init` pinned to `>= 6.0~`.
* **`debian/rules`:** Keep `dh_installsystemd --no-stop-on-upgrade --no-enable --no-start` on all 5 service packages so `#DEBHELPER#` never restarts before `postinst` validation.
* **`debian/shorewall{,6,{-lite,6-lite}}.postinst`:**
  * Gate 5.2 -> 6.0 cutover on `dpkg --compare-versions "$2" lt-nl "6.0~"`.
  * Run `shorewall[6] check` first; abort cutover and keep 5.2 rules active on failure.
  * Only start 6.0 and clear legacy 5.2 xtables chains (preserving `DOCKER*`, `f2b-*`, `LIBVIRT_*`) if `systemctl is-active --quiet shorewall[6].service`.
  * For `shorewall[6]-lite`, skip cutover if `[ -f /var/lib/$PRODUCT/firewall ] && ! grep -q '^g_nft_table=' /var/lib/$PRODUCT/firewall`.

## 5. Build & Verification
```bash
unset PERL_MM_OPT PERL_MB_OPT PERL_LOCAL_LIB_ROOT PERL5LIB
dpkg-buildpackage -us -uc -b -Pnodoc
lintian -I ../shorewall_*_*.changes
```
Target **0 errors, 0 warnings, 0 info** from `lintian -I`.
