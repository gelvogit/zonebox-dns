<h1><img src="docs/logo.svg" alt="" width="40" height="40" align="top"> Zonebox</h1>

Nightly DNS zone copies, compared with the night before. One email says what changed, raises an **ALERT** when a
record that was working changes or the domain itself moves, and every copy is a zone file you can restore from.

- **What changed?** Every added, removed or changed record, with a dated history (or a git log), so you can see
  what other admins, your DNS host, or an attacker did.
- **Have I been hijacked?** Checks the domain at its registry every night: the name servers the `.com` (etc.)
  servers point to, DNSSEC, the registrar and the expiry date.
- **What is dead wood?** A weekly tidy report: CNAMEs pointing at deleted cloud resources (subdomain takeover),
  records pointing at nothing, mail hosts that don't resolve, SPF over its lookup limit, no DMARC.
- **One file, no dependencies**: Python 3.8+ standard library, including its own small DNS client (zone transfers
  with TSIG, and questions straight to each name server). Linux, macOS and Windows.
- **Read-only**: Zonebox never changes a zone.

Same family as [Shoebox](https://gelvogit.github.io/shoebox-backup/) and
[Tickbox](https://gelvogit.github.io/tickbox-runner/).

Website: https://gelvogit.github.io/zonebox-dns/

> Status: **0.1**, in nightly use on a production server. See [DESIGN.md](DESIGN.md) for the design and decisions.

## Quick start

```
git clone https://github.com/gelvogit/zonebox-dns.git /opt/zonebox
mkdir -p /etc/zonebox
cp /opt/zonebox/zones.example.xml /etc/zonebox/zones.xml
cp /opt/zonebox/.env.example      /etc/zonebox/.env
chmod 600 /etc/zonebox/zones.xml /etc/zonebox/.env
# edit both, then:
/opt/zonebox/zonebox.py check        # validates the config and tries each zone; changes nothing
/opt/zonebox/zonebox.py test-email   # sends a sample report
/opt/zonebox/zonebox.py run          # the first copy of every zone
```

Cron (root's crontab), or a [Tickbox](https://github.com/gelvogit/tickbox-runner) job:

```
30 0 * * * /opt/zonebox/zonebox.py run -q
```

`/etc/zonebox/zones.xml` is the default config (or `zones.xml` next to `zonebox.py`, or `$ZONEBOX_CONFIG`, or `-c`).

## Where the records come from

DNS has no "list every record" question that works on the open internet, so each zone says how to read it:

| `source=` | How | Complete? | Needs |
|---|---|---|---|
| `api` | The DNS host's API. **Linode** today | Yes, exact | A **read-only** token in `.env` |
| `axfr` | A zone transfer: one question that returns the whole zone, the way secondary name servers copy it. Read-only; nothing moves | Yes, exact | The DNS host allows this server's IP, or gives you a TSIG key |
| `probe` | Looks names up one by one, straight from the zone's own name servers | Only the names it knows | Nothing |

A `probe` zone learns names from:

- **A seed**: `zonebox.py seed example.net -f export.zone` imports a zone file (or a plain list of names) you
  already have, e.g. an export from the DNS host's control panel. It becomes the baseline: the first run reports
  anything live that differs from it.
- **Common names**: `www`, `mail`, `autodiscover`, `_dmarc`, DKIM selectors, `vpn` and about 90 more.
- **Certificate transparency logs** (`discover="crtsh"`, the default for probe zones): every public certificate is
  logged, so new names that serve HTTPS turn up.
- Your own `<name>` entries, and every name found before.

A probe copy is marked **partial**: a brand-new name with no certificate can go unseen until you add it. For the
hijack question that matters little, because the names that matter are the ones that already work.

## What counts as an ALERT

| Level | Meaning |
|---|---|
| **ALERT** | A record that already existed changed or was removed, or a working name got a new address, mail server, CNAME or SPF/DKIM/DMARC record. The registry name servers changed, the registrar changed, DNSSEC was turned off, or the domain is no longer registered |
| **CHANGE** | Other edits: TTLs, verification TXT records, `_acme-challenge` records, DNSSEC key rollovers, names you don't watch |
| **NEW** | A name that wasn't there before |
| **WARN** | Worth a look: expiry within 30 days, a registry hold, name servers disagreeing with each other or with the API, a name that didn't answer |

With `<watch_existing>yes</watch_existing>` (the default) every name that existed is a working host. Set it to `no`
to watch only the apex, `www`, `mail`, `autodiscover`, `_dmarc`, DKIM keys, the mail hosts and your `<watch>` names.

## Commands

```
zonebox.py run [--only example.com] [--tidy] [--no-email] [--email-to ADDR] [-q]
zonebox.py check                      validate the config, try each zone's source; changes nothing
zonebox.py seed ZONE -f FILE          set a baseline from a zone file, or add a list of names to look up
zonebox.py discover ZONE              names in certificate logs (adds none)
zonebox.py show ZONE                  print the last copy
zonebox.py test-email                 send a sample report
```

Exit code: the number of ALERTs plus zones that could not be read (0 = nothing alarming), capped at 100.

## zones.xml

See [zones.example.xml](zones.example.xml). Unknown elements and attributes are refused, so a typo can't be ignored.

### Config

| Element | Default | Meaning |
|---|---|---|
| `<label>` | required | Shown in the subject: `Zonebox for LABEL, Zones: 4, Changes: 2, Alerts: 0` |
| `<data_dir>` | `/var/lib/zonebox` | The copies: `zones/<zone>.zone`, `state/`, and `history/` when git is off |
| `<log_dir>` | `/var/log/zonebox` | `zonebox.log` (rotated) and `status.json` |
| `<email>` | `always` | `always`, `on_change` (changes, errors or warnings) or `never` |
| `<env_file>` | `.env` next to the config | Secrets |
| `<git>` | `no` | `yes`: `data_dir` is a git repo with one commit per run that changed something (`git log -p`) |
| `<watch_existing>` | `yes` | See above |
| `<tidy_day>` | `sunday` | The tidy report: a day name, `daily` or `never` (`run --tidy` forces it) |
| `<tidy_ports>` | `80,443,25` | An A/AAAA record answering on none of these is reported |
| `<resolver>` | the system's | Resolvers for ordinary lookups, comma separated |
| `<expiry_warn_days>` | `30` | |
| `<timeout>` | `4` | Seconds per DNS question |

### Zones

```xml
<zone name="example.com" source="api" provider="linode" token="LINODE_TOKEN"/>
<zone name="example.org" source="axfr" server="ns1.dnshost.example" tsig="EXAMPLE_ORG_TSIG"/>
<zone name="example.net" source="probe" discover="crtsh">
  <name>intranet</name>     <!-- also look this name up -->
  <watch>vpn</watch>        <!-- a working host even with watch_existing=no -->
  <ignore>dyn-home</ignore> <!-- changes on purpose: leave it out of the report -->
</zone>
```

`token=` and `tsig=` are the **names** of variables in `.env`, never the secrets. `server=` (comma separated,
`host[:port]`) overrides the zone's published name servers. `enabled="no"` keeps a zone in the file without reading it.

## Email

The same look as Shoebox and Tickbox: a red/amber/green badge, tiles (zones, changes, alerts, errors), a table of
zones, then for each zone with changes the records before and after (only the values that changed), the tidy
report on its day, and notes. Plain-text version included. Settings in `.env` (see [.env.example](.env.example)).

## Restoring

`zones/<zone>.zone` is a standard zone file with absolute names. Import it in the DNS host's control panel, or
hand it to whoever runs the zone. `history/` (or `git log`) has every earlier version.

## Security

- **Read-only**: there is no code that writes to a DNS host. Give API tokens read-only access.
- Secrets only in `.env` (`chmod 600`); Zonebox refuses a config or `.env` that other users can change, and warns
  if `.env` is readable by others. Never commit `.env` or a real `zones.xml`.
- The copies list every host name you have: `data_dir` is written root-only (`umask 077`). Keep it out of public
  places.
- TSIG answers are verified message by message (RFC 8945); a wrong key or an unsigned answer is an error.

See [SECURITY.md](SECURITY.md) to report a problem.

## Development

```
python3 -m unittest discover -s tests     # no network: a small fake DNS server runs on 127.0.0.1
ruff check . && ruff format --check .
```

MIT licence.
