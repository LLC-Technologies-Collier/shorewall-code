# Shorewall6-py

IPv6 CLI entrypoint and systemd unit for `Shorewall-py`, integrated as a sibling component of `shorewall-code` (`6.0`).

- **Upstream source:** https://github.com/sol1/shorewall-nft (`0.4.5`, GPLv2)
- **Status:** Packaging integration prototype for review by the `shorewall-nft` and `shorewall-devel` maintainers.

`bin/shorewall6-py` invokes `shorewall_nft.cli.main()` with `argv[0]` set to `shorewall6-py`, which triggers `shorewall_nft`'s IPv6 family detection (`/etc/shorewall6`, `table ip6 shorewall`). It depends on `Shorewall-py` for the shared `shorewall_nft` Python package.
