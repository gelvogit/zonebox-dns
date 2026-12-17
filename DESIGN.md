# Zonebox design (draft for review)

Status: **approved 2026-12-15 with the decisions at the end; 0.1 built 2026-12-15, being proven on a real server.**

## What it is

Zonebox takes a copy of your DNS zones every night, compares it with the night before, and sends **one email**:
what changed, and whether any of it looks like trouble. The copies are kept, so they are also a backup you can
restore from.

It answers four questions:

1. **What changed?** Every added, removed or changed record, with a dated history, so you can see what other
   admins (or your DNS host) did.
2. **Can I put it back?** Each zone is saved as a standard zone file every night.
3. **Have I been hijacked?** Changes to the records that already carry your mail and websites, or to the domain's
   name servers and registrar, are **alerts**. A new name on its own is only a note.
4. **What is dead wood?** A weekly tidy report: records pointing at nothing, dangling CNAMEs (takeover risk),
   duplicates, mail records that don't resolve.

Same family as [Shoebox](https://gelvogit.github.io/shoebox-backup/) and
[Tickbox](https://gelvogit.github.io/tickbox-runner/): one Python file, standard library only (Python 3.8+), an XML
config, a `.env` for secrets, an HTML email with the same look, tests + lint + secret scan in CI, a GitHub Pages site
once it is public. Runs nightly from cron or as a Tickbox job.

### Not in scope

- Not a DNS editor. Zonebox only reads; it never changes a zone (a restore is a file you import yourself).
- Not uptime monitoring. The tidy report checks whether targets exist, not whether sites are healthy.
- No daemon, no web UI. Outputs: the email, the zone copies, a log and a `status.json`.

## Where the records come from

DNS has no "list everything" query that works on the open internet, so each zone says how to read it:

| Source | How | Complete? | Needs |
|---|---|---|---|
| `api` | The DNS host's API exports every record. **Linode** first; Cloudflare etc. later | Yes, exact | A **read-only** API token in `.env` |
| `axfr` | A zone transfer: one DNS query that returns the whole zone (what secondary name servers use). Read-only; nothing is moved | Yes, exact | The DNS host must allow your IP, or give you a TSIG key (better) |
| `probe` | Looks up a list of names every night, straight from the zone's own name servers | Only the names in the list | Nothing. The list comes from a seed, common names and certificate logs (below) |

A `probe` zone gets its name list from three places:

- **Seed** (`zonebox.py seed`): import a zone file or record export you already have (from the DNS host's control
  panel, say). That becomes both the name list and the first night's baseline, so night one starts complete.
- **Common names**: `www`, `mail`, `autodiscover`, `_dmarc`, `selector1._domainkey`, `ftp`, `vpn`, `remote` and
  so on. Built in, extendable in the config.
- **Certificate transparency logs** (crt.sh): every public SSL certificate is logged, so new names that serve HTTPS
  show up there. Optional; names found are added to the list and reported as new.

An `api` or `axfr` zone is also **probed for its watched names** at its own name servers, so Zonebox notices if
what the name servers actually answer differs from what the API says (a stale or tampered server).

## Alert levels

| Level | Meaning | Examples |
|---|---|---|
| **ALERT** | A working record changed or vanished, or the domain itself moved | apex A/AAAA, `www`, MX, mail hosts, SPF/DMARC/DKIM, CAA; the **name servers at the registry**; registrar; DNSSEC turned off |
| **CHANGE** | Any other record changed or was removed | `test` A record now points elsewhere |
| **NEW** | A name that wasn't there before | `crm.example.com` added |
| **WARN** | Housekeeping, or worth a look | domain expires in under 30 days; a probe name stopped answering; name servers disagree with each other or with the API |

"Watched" names (the ALERT ones) are the defaults above plus any you list. Anything already in the zone on the
first night that the tidy report sees serving mail or HTTPS can be watched too (`watch_existing`, decision 3).

## Hijack checks (every night, every zone)

- **Registry name servers**: asks the TLD's own servers (e.g. `.com`) which name servers the domain points to. A
  change here is the classic hijack, and nothing inside the zone shows it.
- **Registrar and expiry** via RDAP (the modern WHOIS, plain HTTPS + JSON).
- **Every name server agrees**: the watched names are asked of each of the zone's name servers, and the SOA serial
  is compared.
- **DNSSEC**: on or off, and whether it still validates (reported, not required).

## Tidy report (weekly, on a set day)

- A/AAAA records whose IP answers on none of 80, 443, 25 (configurable), or is a private address.
- **Dangling CNAMEs**: the target doesn't resolve. Flagged hard when the target is a service someone else could
  claim (`*.azurewebsites.net`, `*.cloudapp.net`, `*.herokuapp.com`, `*.github.io`, S3, ...): subdomain takeover.
- MX hosts that don't resolve; SPF with more than 10 lookups; no DMARC; duplicate records; very old leftovers.
- `<ignore>` in the config to silence a known item.

## Command line

```
zonebox.py --config zones.xml run            # read every zone, compare, save, write status, send the email
zonebox.py --config zones.xml run --only example.com
zonebox.py --config zones.xml check          # validate the config, test each source (API token, AXFR); changes nothing
zonebox.py --config zones.xml seed example.com --file export.txt   # set the baseline + name list from a zone file
zonebox.py --config zones.xml discover example.com   # show names found in certificate logs, add none
zonebox.py --config zones.xml tidy           # run the tidy report now
zonebox.py --config zones.xml test-email     # send a sample report
```

Exit code: number of ALERTs (0 = nothing alarming), capped at 100. Same convention as Shoebox and Tickbox.

## Config: `zones.xml`

```xml
<zonebox>
  <config>
    <label>MY_SERVER</label>                <!-- email subject and heading -->
    <data_dir>/var/lib/zonebox</data_dir>    <!-- zone copies + history (a git repo if git is installed) -->
    <log_dir>/var/log/zonebox</log_dir>
    <email>always</email>                   <!-- always | on_change | never -->
    <tidy_day>sunday</tidy_day>
    <env_file>/etc/zonebox/.env</env_file>   <!-- API tokens, TSIG keys, SMTP login -->
  </config>

  <!-- Exact copy through the DNS host's API -->
  <zone name="example.com" source="api" provider="linode" token="LINODE_TOKEN"/>

  <!-- Zone transfer allowed for this server, signed with a TSIG key from .env -->
  <zone name="example.org" source="axfr" server="ns1.dnshost.example" tsig="EXAMPLE_ORG_TSIG"/>

  <!-- No API or AXFR: look up a list of names. Seeded once from an export; crt.sh finds new ones -->
  <zone name="example.net" source="probe" discover="crtsh">
    <name>intranet</name>                  <!-- extra names to look up -->
    <watch>vpn</watch>                     <!-- treat as a working host: a change is an ALERT -->
    <ignore>old-test</ignore>              <!-- leave out of the tidy report -->
  </zone>
</zonebox>
```

`.env` holds only secrets, by the names the config uses: `LINODE_TOKEN=...` (read-only Domains scope),
`EXAMPLE_ORG_TSIG=hmac-sha256:keyname:secret`, and the same `SMTP_*`/`EMAIL_*` lines as Shoebox. Zonebox refuses to
run if the config or `.env` is writable by group/other, as Tickbox does.

## What it keeps

```
/var/lib/zonebox/
  example.com.zone            tonight's copy, standard zone-file format, sorted: diff-friendly and importable
  history/example.com/2026-12-15.zone   a dated copy whenever it changed
  .git/                       if git is installed: one commit per night with changes (git log = the change log)
/var/log/zonebox/
  zonebox.log, status.json    the run log; machine-readable summary (like Tickbox's)
```

Restore: import the `.zone` file in the DNS host's control panel (Linode: "Import a zone" takes one), or hand it
to whoever runs the zone.

## The email

Same look as Shoebox and Tickbox.

- Subject: `Zonebox for MY_SERVER, Zones: 4, Changes: 2, Alerts: 0`.
- Badge: "No changes" / "2 changes" / "1 ALERT".
- One section per zone with changes: a red/amber/green table of records, before and after.
- The weekly tidy section, when it runs.
- A plain-text version.

## Safety

- Read-only everywhere: API tokens should be read-only, and Zonebox has no code that writes to a DNS host.
- Secrets only in `.env` (mode 600); `.env` and real configs never in git; gitleaks in CI.
- The zone copies list every host name you have: keep `data_dir` root-only (`700`). Not in the public repo, ever.

## Decisions (2026-12-15)

1. **DNS lookups**: a small DNS client built into Zonebox (standard library only). It also does AXFR (with TSIG)
   and asks each name server directly. Runs the same on Linux and Windows.
2. **Email**: `always` by default, so you know it ran; `on_change` and `never` are there for later.
3. **Watched names**: start with **all of them** (`<watch_existing>yes</watch_existing>`): a change to any record
   that already existed is an ALERT. A new name is NEW. Tweak later if it is too noisy.
4. **History**: git in `data_dir` is **optional** (`<git>yes</git>`, off by default); without it Zonebox keeps dated
   copies in `history/`.
5. **Repo name**: `gelvogit/zonebox-dns`, private until proven on a real server, then public.

Two small changes from the draft, found while designing the checks:

- **Name servers disagreeing** (with each other, or with the API) is a **WARN**, not an ALERT: it happens for a few
  minutes after every legitimate change while the servers catch up. The registry name servers changing stays an ALERT.
- Records that change by design are never ALERTs: `_acme-challenge` TXT records (certificates) and DNSSEC keys
  (key rollovers) are reported as CHANGE.
