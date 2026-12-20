# Shorewall-py

Python `nftables` compiler engine integrated as a sibling component of `shorewall-code` (`6.0`).

- **Upstream source:** https://github.com/sol1/shorewall-nft (`0.4.5`, GPLv2)
- **Status:** Packaging integration prototype for review by the `shorewall-nft` and `shorewall-devel` maintainers.

`Shorewall-py` installs the `shorewall_nft` Python 3 package (unmodified from `src/shorewall_nft/`) and the `shorewall-py` CLI entrypoint so it can be packaged and installed alongside the Perl `shorewall` / `shorewall6` packages without file conflicts.
