# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org/); while the version is 0.x,
a minor release can change the config format, and says so here.

## 0.1.0 - 2026-12-15

First version.

- Three ways to read a zone: `api` (Linode), `axfr` (zone transfer, optional TSIG verified per RFC 8945) and
  `probe` (names looked up at the zone's own name servers: seed, common names, crt.sh, your `<name>`s).
- Built-in DNS client (UDP with TCP fallback, EDNS, name compression, A/AAAA/NS/CNAME/SOA/MX/TXT/SRV/CAA/DS/DNSKEY/
  TLSA/SSHFP/NAPTR, anything else in RFC 3597 form). Lookups run 8 at a time.
- Levels ALERT / CHANGE / NEW / WARN; `<watch_existing>yes</watch_existing>` by default.
- Registry checks every night: delegation at the parent zone, DS, registrar, expiry and status (RDAP).
- Name servers compared with each other and with the API. Weekly tidy report.
- Copies as standard zone files; `history/` or `<git>yes</git>`. `seed`, `discover`, `show`, `check`, `test-email`.
- One email (HTML + plain text) in the Shoebox/Tickbox style; `status.json`; exit code = alerts + errors.
