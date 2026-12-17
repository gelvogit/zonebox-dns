"""Zonebox tests: standard library unittest, no internet (a small fake DNS server runs on 127.0.0.1).

python3 -m unittest discover -s tests
"""

import base64
import hmac
import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import zonebox as zb  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ZONE = "example.com."
KEY_TEXT = "hmac-sha256:zonebox-test:" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
SOA = "ns1.example.com. hostmaster.example.com. 2026121501 3600 600 1209600 300"


# ------------------------------------------------------------------------------------------ fake DNS server
def enc_rdata(t, v):
    if t == "A":
        return ipaddress.IPv4Address(v).packed
    if t == "AAAA":
        return ipaddress.IPv6Address(v).packed
    if t in ("NS", "CNAME"):
        return zb.encode_name(v)
    if t == "MX":
        pref, host = v.split()
        return struct.pack("!H", int(pref)) + zb.encode_name(host)
    if t == "TXT":
        data = v.encode()
        return b"".join(bytes([len(c)]) + c for c in [data[i : i + 255] for i in range(0, len(data), 255)] or [b""])
    if t == "SOA":
        p = v.split()
        return zb.encode_name(p[0]) + zb.encode_name(p[1]) + struct.pack("!5I", *map(int, p[2:]))
    if t == "CAA":
        flags, tag, val = v.split(" ", 2)
        return bytes([int(flags), len(tag)]) + tag.encode() + val.encode()
    raise ValueError(t)


def enc_rr(name, t, ttl, v):
    rd = enc_rdata(t, v)
    return zb.encode_name(name) + struct.pack("!HHIH", zb.TYPES[t], 1, ttl, len(rd)) + rd


class FakeDNS:
    """Answers from `records` {name: [(type, ttl, value)]} for one zone, on UDP and TCP, with AXFR (+ TSIG)."""

    def __init__(self, records, zone=ZONE, key=None, refuse_axfr=False, drop=(), tc=(), sign=True):
        self.records, self.zone, self.key = records, zone, key
        self.refuse_axfr, self.drop, self.tc, self.sign = refuse_axfr, set(drop), set(tc), sign
        self.delegations = {n for n, rrs in records.items() if n != zone and any(t == "NS" for t, _, _ in rrs)}
        for _ in range(20):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        self.tcp.listen(5)
        self.addr = "127.0.0.1:%d" % self.port
        self.stop = False
        self.queries = 0
        for target in (self._udp_loop, self._tcp_loop):
            threading.Thread(target=target, daemon=True).start()

    def close(self):
        self.stop = True
        self.udp.close()
        self.tcp.close()

    def _udp_loop(self):
        while not self.stop:
            try:
                data, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            out = self.answer(data, tcp=False)
            if out:
                try:
                    self.udp.sendto(out[0], peer)
                except OSError:
                    return

    def _tcp_loop(self):
        while not self.stop:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                try:
                    data = zb._tcp_read(conn)
                    for msg in self.answer(data, tcp=True):
                        zb._tcp_send(conn, msg)
                except (OSError, zb.DNSError):
                    pass

    def _msg(self, q, answers, rcode=0, aa=True, authority=(), tc=False):
        qid = q.raw[:2]
        flags = 0x8000 | (0x0400 if aa else 0) | (0x0200 if tc else 0) | rcode
        qend = 12 + len(zb.encode_name(q.questions[0][0])) + 4
        return (
            qid
            + struct.pack("!5H", flags, 1, len(answers), len(authority), 0)
            + q.raw[12:qend]
            + b"".join(answers)
            + b"".join(authority)
        )

    def answer(self, data, tcp):
        self.queries += 1
        q = zb.Message(data)
        name, qtype, _ = q.questions[0]
        tname = zb.TYPE_NAMES.get(qtype)
        if name in self.drop:
            return []
        if tname == "AXFR":
            return self.axfr(q, data)
        for cut in self.delegations:
            if zb.in_zone(name, cut):
                ns = [enc_rr(cut, t, ttl, v) for t, ttl, v in self.records[cut] if t == "NS"]
                return [self._msg(q, [], aa=False, authority=ns)]
        rrs = self.records.get(name)
        if rrs is None:
            wild = self.records.get("*." + self.zone)
            if wild is None or not zb.in_zone(name, self.zone):
                soa = [enc_rr(self.zone, "SOA", 300, SOA)]
                return [self._msg(q, [], rcode=3, authority=soa)]
            rrs = wild
        if name in self.tc and not tcp:
            return [self._msg(q, [], tc=True)]
        cname = [(t, ttl, v) for t, ttl, v in rrs if t == "CNAME"]
        use = cname if cname and tname != "CNAME" else [(t, ttl, v) for t, ttl, v in rrs if t == tname]
        return [self._msg(q, [enc_rr(name, t, ttl, v) for t, ttl, v in use])]

    def axfr(self, q, data):
        if self.refuse_axfr:
            return [self._msg(q, [], rcode=5)]
        req_mac = None
        if self.key:
            m = zb.Message(data)
            tsig = m.additional[-1] if m.additional and m.additional[-1].type == 250 else None
            if tsig is None:
                return [self._msg(q, [], rcode=9)]
            req_mac = zb._tsig_fields(m, tsig)[3]
        soa = enc_rr(self.zone, "SOA", 300, SOA)
        body = [enc_rr(n, t, ttl, v) for n, rrs in sorted(self.records.items()) for t, ttl, v in rrs if t != "SOA"]
        half = len(body) // 2
        msgs = [self._msg(q, [soa] + body[:half]), self._msg(q, body[half:] + [soa])]
        if not (self.key and self.sign):
            return msgs
        out, prior = [], req_mac
        for i, raw in enumerate(msgs):
            now = int(time.time())
            if i == 0:
                mac_data = struct.pack("!H", len(prior)) + prior + raw + zb._tsig_vars(self.key, now, 300)
            else:
                mac_data = struct.pack("!H", len(prior)) + prior + raw + zb._time48(now) + struct.pack("!H", 300)
            mac = hmac.new(self.key.secret, mac_data, self.key.digest).digest()
            rdata = (
                zb.encode_name(self.key.alg)
                + zb._time48(now)
                + struct.pack("!HH", 300, len(mac))
                + mac
                + raw[:2]
                + b"\0\0\0\0"
            )
            rr = zb.encode_name(self.key.name) + struct.pack("!HHIH", 250, 255, 0, len(rdata)) + rdata
            ar = struct.unpack("!H", raw[10:12])[0] + 1
            out.append(raw[:10] + struct.pack("!H", ar) + raw[12:] + rr)
            prior = mac
        return out


def sample_records():
    return {
        ZONE: [
            ("SOA", 300, SOA),
            ("NS", 300, "ns1.example.com."),
            ("A", 300, "192.0.2.1"),
            ("MX", 300, "10 mail.example.com."),
            ("TXT", 300, "v=spf1 mx -all"),
        ],
        "www." + ZONE: [("A", 300, "192.0.2.1")],
        "mail." + ZONE: [("A", 300, "192.0.2.2")],
        "shop." + ZONE: [("CNAME", 300, "shops.example.net.")],
        "_dmarc." + ZONE: [("TXT", 300, "v=DMARC1; p=none")],
        "sub." + ZONE: [("NS", 300, "ns.elsewhere.example.")],
    }


def read(path):
    with open(path) as f:
        return f.read()


def write(path, text, mode=0o600):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.xml = os.path.join(self.dir, "zones.xml")
        self.servers = []
        zb._ADDR_CACHE.clear()

    def tearDown(self):
        for s in self.servers:
            s.close()
        self.tmp.cleanup()

    def server(self, records=None, **kw):
        s = FakeDNS(records if records is not None else sample_records(), **kw)
        self.servers.append(s)
        return s

    def config(self, zones, extra="<email>never</email>", env=""):
        write(
            self.xml,
            "<zonebox><config><label>TEST_BOX</label><data_dir>%s/data</data_dir><log_dir>%s/logs</log_dir>"
            "<resolver>127.0.0.1:9</resolver><timeout>1</timeout>%s</config>%s</zonebox>"
            % (self.dir, self.dir, extra, zones),
        )
        write(os.path.join(self.dir, ".env"), env)
        return zb.Config(self.xml)

    def run_zonebox(self, cfg, **kw):
        with mock.patch.object(zb, "rdap", side_effect=zb.ZoneboxError("offline")), mock.patch.object(
            zb, "registry_check", side_effect=zb.DNSError("offline")
        ):
            n = zb.Run(cfg, quiet=True, **kw).execute()
        with open(os.path.join(self.dir, "logs", "status.json")) as f:
            return n, json.load(f)


# ----------------------------------------------------------------------------------------------- the tests
class TestWire(unittest.TestCase):
    def test_names(self):
        self.assertEqual(zb.encode_name("www.example.com."), b"\x03www\x07example\x03com\x00")
        self.assertEqual(zb.encode_name("."), b"\x00")
        msg = b"\x00" * 12 + b"\x03www\x07example\x03com\x00" + b"\x04mail\xc0\x10"
        self.assertEqual(zb.decode_name(msg, 12), ("www.example.com.", 29))
        self.assertEqual(zb.decode_name(msg, 29)[0], "mail.example.com.")
        with self.assertRaises(zb.DNSError):
            zb.decode_name(b"\x00" * 12 + b"\xc0\x0c", 12)  # points at itself
        with self.assertRaises(zb.DNSError):
            zb.encode_name("a" * 64 + ".com")

    def test_rdata_round_trip(self):
        cases = [
            ("A", "192.0.2.1", "192.0.2.1"),
            ("AAAA", "2001:db8::1", "2001:db8::1"),
            ("CNAME", "target.example.net.", "target.example.net."),
            ("MX", "10 mail.example.com.", "10 mail.example.com."),
            ("SOA", SOA, SOA),
            ("CAA", "0 issue letsencrypt.org", '0 issue "letsencrypt.org"'),
        ]
        for t, wire, text in cases:
            with self.subTest(t=t):
                rd = enc_rdata(t, wire)
                self.assertEqual(zb.rdata_text(zb.TYPES[t], rd, 0, len(rd)), text)

    def test_txt_is_split_at_255(self):
        long = "v=DKIM1; p=" + "A" * 400
        rd = enc_rdata("TXT", long)
        text = zb.rdata_text(16, rd, 0, len(rd))
        self.assertEqual(text.count('" "'), 1)
        self.assertEqual(zb.txt_text(long.encode()), text)
        self.assertEqual(zb.quote(b'a"b\\c\x01'), '"a\\"b\\\\c\\001"')

    def test_unknown_type_is_generic(self):
        self.assertEqual(zb.rdata_text(65280, b"\x01\x02", 0, 2), "\\# 2 0102")


class TestZoneFile(unittest.TestCase):
    TEXT = """$ORIGIN example.com.
$TTL 1h
@   IN SOA ns1 hostmaster (
        2026121501 ; serial
        3600 600 2w 300 )
    IN NS   ns1
    IN MX   10 mail
    IN TXT  "v=spf1 " "mx -all"
www 300 A   192.0.2.1
mail    A   192.0.2.2   ; a comment
shop    CNAME shops.example.net.
_sip._tcp SRV 10 5 5060 sip
@ CAA 0 issue "letsencrypt.org"
txt TXT "semi;colon" "quote\\"d"
"""

    def test_parse(self):
        snap = zb.parse_zone_file(self.TEXT, "example.com")
        self.assertEqual(snap[(ZONE, "SOA")].values, {SOA.replace("1209600", "1209600")})
        self.assertEqual(snap[(ZONE, "SOA")].ttl, 3600)
        self.assertEqual(snap[(ZONE, "MX")].values, {"10 mail.example.com."})
        self.assertEqual(snap[(ZONE, "TXT")].values, {'"v=spf1 mx -all"'})
        self.assertEqual(snap[("www." + ZONE, "A")].ttl, 300)
        self.assertEqual(snap[("shop." + ZONE, "CNAME")].values, {"shops.example.net."})
        self.assertEqual(snap[("_sip._tcp." + ZONE, "SRV")].values, {"10 5 5060 sip.example.com."})
        self.assertEqual(snap[(ZONE, "CAA")].values, {'0 issue "letsencrypt.org"'})
        self.assertEqual(snap[("txt." + ZONE, "TXT")].values, {'"semi;colonquote\\"d"'})

    def test_round_trip(self):
        snap = zb.parse_zone_file(self.TEXT, ZONE)
        again = zb.parse_zone_file(zb.zone_text(ZONE, snap, ["header"]), ZONE)
        self.assertEqual(snap, again)

    def test_names_list(self):
        self.assertEqual(zb.read_names_list("www\n# c\nvpn.example.com.\n", ZONE), ["www." + ZONE, "vpn.example.com."])
        self.assertIsNone(zb.read_names_list("www 300 IN A 192.0.2.1\n", ZONE))

    def test_bad_lines(self):
        for text, msg in (("www IN BOGUS 1\n", "unknown record type"), ("$INCLUDE x\n", "not supported")):
            with self.subTest(text=text), self.assertRaises(zb.ZoneboxError) as e:
                zb.parse_zone_file(text, ZONE)
            self.assertIn(msg, str(e.exception))


class TestDNS(Base):
    def test_query_and_nxdomain(self):
        s = self.server()
        m = zb.query(s.addr, "www.example.com.", "A")
        self.assertTrue(m.aa)
        self.assertEqual([rr.text for rr in m.answer], ["192.0.2.1"])
        self.assertEqual(zb.query(s.addr, "nope.example.com.", "A").rcode, 3)

    def test_truncated_answer_retries_over_tcp(self):
        s = self.server(tc={"www." + ZONE})
        m = zb.query(s.addr, "www.example.com.", "A")
        self.assertEqual([rr.text for rr in m.answer], ["192.0.2.1"])

    def test_no_answer_raises(self):
        s = self.server(drop={"www." + ZONE})
        with self.assertRaises(zb.DNSError):
            zb.query(s.addr, "www.example.com.", "A", timeout=0.3, tries=1)

    def test_probe(self):
        s = self.server()
        names = [zb.absolutize(n, ZONE) for n in ("@", "www", "mail", "shop", "_dmarc", "nope", "sub", "a.sub")]
        snap, unknown, wild = zb.probe_zone(ZONE, s.addr, names, set(), timeout=1)
        self.assertEqual(unknown, [])
        self.assertFalse(wild)
        self.assertEqual(snap[(ZONE, "MX")].values, {"10 mail.example.com."})
        self.assertEqual(snap[("shop." + ZONE, "CNAME")].values, {"shops.example.net."})
        self.assertEqual(snap[("sub." + ZONE, "NS")].values, {"ns.elsewhere.example."})
        self.assertNotIn(("nope." + ZONE, "A"), snap)
        self.assertFalse(any(o == "a.sub." + ZONE for o, _ in snap))

    def test_probe_wildcard_and_unknown(self):
        recs = sample_records()
        recs["*." + ZONE] = [("A", 300, "192.0.2.50")]
        s = self.server(recs, drop={"mail." + ZONE})
        names = [zb.absolutize(n, ZONE) for n in ("www", "random-name", "mail")]
        snap, unknown, wild = zb.probe_zone(ZONE, s.addr, names, set(), timeout=0.3)
        self.assertTrue(wild)
        self.assertIn(("www." + ZONE, "A"), snap)
        self.assertNotIn(("random-name." + ZONE, "A"), snap)  # only the wildcard answered
        self.assertEqual(unknown, ["mail." + ZONE])


class TestAxfr(Base):
    def test_plain(self):
        s = self.server()
        rrs = zb.axfr(s.addr, ZONE)
        self.assertEqual(rrs[0].tname, "SOA")
        self.assertEqual(sum(1 for rr in rrs if rr.tname == "SOA"), 1)  # closing SOA left out
        self.assertIn("192.0.2.2", [rr.text for rr in rrs])

    def test_tsig(self):
        key = zb.TsigKey(KEY_TEXT)
        s = self.server(key=key)
        self.assertGreater(len(zb.axfr(s.addr, ZONE, key)), 5)

    def test_tsig_wrong_secret_and_unsigned(self):
        key = zb.TsigKey(KEY_TEXT)
        s = self.server(key=key)
        wrong = zb.TsigKey("hmac-sha256:zonebox-test:" + base64.b64encode(b"x" * 32).decode())
        with self.assertRaises(zb.DNSError) as e:
            zb.axfr(s.addr, ZONE, wrong)
        self.assertIn("does not match", str(e.exception))
        s2 = self.server(key=key, sign=False)
        with self.assertRaises(zb.DNSError) as e:
            zb.axfr(s2.addr, ZONE, key)
        self.assertIn("not signed", str(e.exception))

    def test_refused(self):
        s = self.server(refuse_axfr=True)
        with self.assertRaises(zb.DNSError) as e:
            zb.axfr(s.addr, ZONE)
        self.assertIn("REFUSED", str(e.exception))

    def test_bad_key_text(self):
        for bad in ("sha256:x:y", "hmac-sha256:x", "hmac-sha256:k:not base64!"):
            with self.subTest(bad=bad), self.assertRaises(zb.ZoneboxError):
                zb.TsigKey(bad)


class TestLinode(unittest.TestCase):
    def test_mapping(self):
        domains = {"data": [{"id": 7, "domain": "example.com", "type": "master", "status": "active", "ttl_sec": 0}],
                   "pages": 1}  # fmt: skip
        records = {
            "data": [
                {"type": "A", "name": "", "target": "192.0.2.1", "ttl_sec": 300},
                {"type": "A", "name": "www", "target": "192.0.2.1", "ttl_sec": 0},
                {"type": "MX", "name": "", "target": "mail.example.com", "priority": 10, "ttl_sec": 300},
                {"type": "TXT", "name": "", "target": '"v=spf1 mx -all"', "ttl_sec": 300},
                {"type": "CNAME", "name": "shop", "target": "shops.example.net", "ttl_sec": 300},
                {"type": "CAA", "name": "", "tag": "issue", "target": "letsencrypt.org", "ttl_sec": 300},
                {"type": "SRV", "name": "", "service": "sip", "protocol": "tcp", "target": "sip.example.com",
                 "priority": 10, "weight": 5, "port": 5060, "ttl_sec": 300},
            ],
            "pages": 1,
        }  # fmt: skip

        def fake(url, headers=None, timeout=30):
            self.assertEqual(headers["Authorization"], "Bearer TOKEN")
            return records if "/records" in url else domains

        with mock.patch.object(zb, "http_json", side_effect=fake):
            snap, notes = zb.linode_zone(ZONE, "TOKEN")
        self.assertEqual(notes, [])
        self.assertEqual(snap[("www." + ZONE, "A")].ttl, 86400)  # 0 = the zone default
        self.assertEqual(snap[(ZONE, "MX")].values, {"10 mail.example.com."})
        self.assertEqual(snap[(ZONE, "TXT")].values, {'"v=spf1 mx -all"'})
        self.assertEqual(snap[(ZONE, "CAA")].values, {'0 issue "letsencrypt.org"'})
        self.assertEqual(snap[("_sip._tcp." + ZONE, "SRV")].values, {"10 5 5060 sip.example.com."})

    def test_errors(self):
        with mock.patch.object(zb, "http_json", side_effect=zb.ZoneboxError("api.linode.com answered HTTP 401")):
            with self.assertRaises(zb.ZoneboxError) as e:
                zb.linode_zone(ZONE, "BAD")
        self.assertIn("rejected the API token", str(e.exception))
        with mock.patch.object(zb, "http_json", return_value={"data": [], "pages": 1}):
            with self.assertRaises(zb.ZoneboxError) as e:
                zb.linode_zone(ZONE, "T")
        self.assertIn("not in this Linode account", str(e.exception))


class TestDiff(Base):
    def snaps(self, old_text, new_text):
        return zb.parse_zone_file(old_text, ZONE), zb.parse_zone_file(new_text, ZONE)

    def levels(self, cfg, old_text, new_text, ttls=True):
        old, new = self.snaps(old_text, new_text)
        return [(c["name"], c["type"], c["kind"], c["level"]) for c in zb.diff(cfg, cfg.zones[0], old, new, ttls)]

    BASE = "@ 300 A 192.0.2.1\n@ 300 MX 10 mail\nwww 300 A 192.0.2.1\nmail 300 A 192.0.2.2\nold 300 A 192.0.2.9\n"

    def test_levels(self):
        cfg = self.config('<zone name="example.com" source="probe"><ignore>skip</ignore></zone>')
        new = self.BASE.replace("10 mail", "10 mx.attacker.example.").replace("old 300 A 192.0.2.9\n", "")
        new += 'crm 300 CNAME crm.host.example.\n@ 300 TXT "google-site-verification=x"\n'
        new += "www 300 AAAA 2001:db8::1\nwww 600 A 192.0.2.1\nskip 300 A 192.0.2.3\n"
        new = new.replace("www 300 A 192.0.2.1\n", "")
        got = self.levels(cfg, self.BASE, new)
        self.assertIn((ZONE, "MX", "changed", "ALERT"), got)
        self.assertIn(("old." + ZONE, "A", "removed", "ALERT"), got)
        self.assertIn(("crm." + ZONE, "CNAME", "added", "NEW"), got)
        self.assertIn((ZONE, "TXT", "added", "CHANGE"), got)  # a verification token, not SPF
        self.assertIn(("www." + ZONE, "AAAA", "added", "ALERT"), got)  # a new address for a working host
        self.assertIn(("www." + ZONE, "A", "ttl", "CHANGE"), got)
        self.assertFalse(any(n == "skip." + ZONE for n, *_ in got))
        self.assertNotIn("ttl", [k for *_, k, _ in self.levels(cfg, self.BASE, new, ttls=False)])

    def test_changed_shows_only_the_difference(self):
        cfg = self.config('<zone name="example.com" source="probe"/>')
        old, new = self.snaps(
            "@ 300 MX 10 a.example.\n@ 300 MX 20 b.example.\n", "@ 300 MX 10 a.example.\n@ 300 MX 20 c.example.\n"
        )
        c = zb.diff(cfg, cfg.zones[0], old, new)[0]
        self.assertEqual((c["before"], c["after"], c["same"]), (["20 b.example."], ["20 c.example."], 1))
        self.assertIn("(1 unchanged)", zb.change_line(c))

    def test_quiet_kinds(self):
        cfg = self.config('<zone name="example.com" source="probe"/>')
        old = '@ 300 SOA ns1 h 1 2 3 4 5\n_acme-challenge 60 TXT "a"\n'
        new = '@ 300 SOA ns1 h 2 2 3 4 5\n_acme-challenge 60 TXT "b"\n'
        self.assertEqual(self.levels(cfg, old, new), [("_acme-challenge." + ZONE, "TXT", "changed", "CHANGE")])

    def test_watch_existing_off(self):
        cfg = self.config('<zone name="example.com" source="probe"><watch>vpn</watch></zone>',
                          extra="<email>never</email><watch_existing>no</watch_existing>")  # fmt: skip
        old = self.BASE + "vpn 300 A 192.0.2.5\ntest 300 A 192.0.2.6\n"
        new = (
            old.replace("192.0.2.5", "192.0.2.55").replace("192.0.2.6", "192.0.2.66").replace("192.0.2.2", "192.0.2.22")
        )
        got = {n: lv for n, _, _, lv in self.levels(cfg, old, new)}
        self.assertEqual(got, {"vpn." + ZONE: "ALERT", "test." + ZONE: "CHANGE", "mail." + ZONE: "ALERT"})


class TestConfig(Base):
    def test_defaults(self):
        cfg = self.config('<zone name="example.com" source="probe"/>', extra="")
        self.assertEqual((cfg.email_mode, cfg.git, cfg.watch_existing, cfg.tidy_day), ("always", False, True, "sunday"))
        self.assertEqual(cfg.zones[0].discover, "crtsh")

    def test_refuses_mistakes(self):
        cases = {
            '<zone name="example.com" source="probe"><wach>x</wach></zone>': "unknown element <wach>",
            '<zone name="example.com" source="dig"/>': "source=",
            '<zone name="example.com" source="api"/>': 'provider="linode"',
            '<zone name="example.com" source="api" provider="linode" token="9X"/>': "NAME of a variable",
            '<zone name="example.com" source="probe" tsig="K"/>': 'only for source="axfr"',
            '<zone name="example.com" source="probe" provider="linode"/>': 'only for source="api"',
            '<zone name="not a zone" source="probe"/>': "needs a name",
            '<zone name="example.com" source="probe"/><zone name="EXAMPLE.com." source="probe"/>': "listed twice",
            '<zone name="example.com" source="probe"><smtp_password>x</smtp_password></zone>': ".env",
            "": "no <zone>",
        }
        for zones, msg in cases.items():
            with self.subTest(zones=zones), self.assertRaises(zb.ZoneboxError) as e:
                self.config(zones)
            self.assertIn(msg, str(e.exception))

    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_refuses_config_others_can_change(self):
        self.config('<zone name="example.com" source="probe"/>')
        os.chmod(self.xml, 0o666)
        with self.assertRaises(zb.ZoneboxError) as e:
            zb.Config(self.xml)
        self.assertIn("chmod go-w", str(e.exception))

    def test_secrets_come_from_env(self):
        cfg = self.config(
            '<zone name="example.com" source="api" provider="linode"/>'
            '<zone name="example.org" source="axfr" tsig="ORG_KEY"/>',
            env="LINODE_TOKEN=abc\nORG_KEY=%s\n" % KEY_TEXT,
        )
        self.assertEqual(cfg.zones[0].token, "abc")
        self.assertEqual(cfg.zones[1].tsig.name, "zonebox-test.")

    def test_example_config_is_valid(self):
        cfg = zb.Config(os.path.join(ROOT, "zones.example.xml"), env_path="/nonexistent", check_perms=False)
        self.assertEqual({z.source for z in cfg.zones}, {"api", "axfr", "probe"})


class TestRun(Base):
    def zones_xml(self, s, source="probe"):
        return '<zone name="example.com" source="%s" server="%s" discover="no"/>' % (source, s.addr)

    def test_first_then_change_then_error(self):
        s = self.server()
        cfg = self.config(self.zones_xml(s))
        n, st = self.run_zonebox(cfg)
        self.assertEqual((n, st["results"][0]["result"]), (0, "FIRST"))
        self.assertTrue(os.path.exists(cfg.zone_file(ZONE)))
        hist = os.listdir(os.path.join(self.dir, "data", "history", "example.com"))
        self.assertEqual(len(hist), 1)
        if os.name == "posix":
            self.assertEqual(os.stat(cfg.zone_file(ZONE)).st_mode & 0o077, 0)  # root-only copies
        # nothing changed
        n, st = self.run_zonebox(cfg)
        self.assertEqual((n, st["changes"], st["results"][0]["result"]), (0, 0, "OK"))
        # the MX moves and a new name appears
        s.records[ZONE][3] = ("MX", 300, "10 mx.attacker.example.")
        s.records["new." + ZONE] = [("A", 300, "192.0.2.77")]
        cfg.zones[0].names.append("new." + ZONE)
        n, st = self.run_zonebox(cfg)
        self.assertEqual(n, 1)
        self.assertEqual(st["subject"], "Zonebox for TEST_BOX, Zones: 1, Changes: 2, Alerts: 1")
        levels = {(c["name"], c["level"]) for c in st["results"][0]["changes"]}
        self.assertEqual(levels, {(ZONE, "ALERT"), ("new." + ZONE, "NEW")})
        self.assertIn("ALERT", zb.report_html(st))
        # the server goes away: an ERROR, and the last copy is kept
        s.close()
        before = read(cfg.zone_file(ZONE))
        n, st = self.run_zonebox(cfg)
        self.assertEqual((n, st["errors"], st["results"][0]["result"]), (1, 1, "ERROR"))
        self.assertEqual(read(cfg.zone_file(ZONE)), before)

    def test_axfr_source(self):
        s = self.server()
        cfg = self.config(self.zones_xml(s, "axfr"))
        n, st = self.run_zonebox(cfg)
        self.assertEqual(st["results"][0]["result"], "FIRST")
        self.assertTrue(st["results"][0]["complete"])
        self.assertGreaterEqual(st["results"][0]["records"], 9)

    def test_seed_then_run_reports_the_difference(self):
        s = self.server()
        cfg = self.config(self.zones_xml(s))
        seed = os.path.join(self.dir, "export.txt")
        write(seed, "$ORIGIN example.com.\n@ 300 A 192.0.2.1\nwww 300 A 192.0.2.99\nmail 300 A 192.0.2.2\n")
        with mock.patch("sys.stdout"):
            zb.cmd_seed(cfg, "example.com", seed)
        n, st = self.run_zonebox(cfg)
        www = [c for c in st["results"][0]["changes"] if c["name"] == "www." + ZONE]
        self.assertEqual((www[0]["level"], www[0]["after"]), ("ALERT", ["192.0.2.1"]))

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_history(self):
        s = self.server()
        cfg = self.config(self.zones_xml(s), extra="<email>never</email><git>yes</git>")
        self.run_zonebox(cfg)
        s.records["www." + ZONE] = [("A", 300, "192.0.2.100")]
        self.run_zonebox(cfg)
        log = subprocess.run(["git", "-C", cfg.data_dir, "log", "--oneline"], stdout=subprocess.PIPE).stdout.decode()
        self.assertEqual(len(log.splitlines()), 2)
        self.assertFalse(os.path.exists(os.path.join(cfg.data_dir, "history")))

    def test_email_modes(self):
        s = self.server()
        cfg = self.config(self.zones_xml(s), extra="<email>on_change</email>")
        with mock.patch.object(zb, "send_email", return_value=None) as send:
            self.run_zonebox(cfg)  # first copy, nothing changed
            self.assertFalse(send.called)
            cfg.email_mode = "always"
            self.run_zonebox(cfg)
            self.assertTrue(send.called)

    def test_cli(self):
        s = self.server()
        self.config(self.zones_xml(s))
        with mock.patch("sys.stdout"), mock.patch.object(zb, "rdap", side_effect=zb.ZoneboxError("x")), \
                mock.patch.object(zb, "registry_check", side_effect=zb.DNSError("x")):  # fmt: skip
            self.assertEqual(zb.main(["-c", self.xml, "run", "-q"]), 0)
            self.assertEqual(zb.main(["-c", self.xml, "show", "example.com"]), 0)
            self.assertEqual(zb.main(["-c", self.xml, "run", "--only", "example.org"]), 1)
        out = subprocess.run([sys.executable, os.path.join(ROOT, "zonebox.py"), "--version"], stdout=subprocess.PIPE)
        self.assertIn(zb.VERSION, out.stdout.decode())


class TestHijackAndTidy(Base):
    def test_registry_ns_change_is_an_alert(self):
        cfg = self.config('<zone name="example.com" source="probe"/>')
        state = {"registry": {"ns": ["ns1.good.example."], "ds": True}}
        reg = {"parent": "com.", "ns": ["ns1.evil.example."], "ds": False, "registered": True}
        info = {"registrar": "New Registrar", "expiry": "2026-12-20", "status": ["clientHold"]}
        old_info = {"registrar": "Old Registrar", "expiry": "2026-12-20"}
        state["rdap"] = old_info
        with mock.patch.object(zb, "registry_check", return_value=reg), mock.patch.object(
            zb, "rdap", return_value=info
        ):
            changes, warns, _ = zb.hijack_checks(cfg, cfg.zones[0], state, None, zb.dt.datetime(2026, 12, 15))
        kinds = {(c["type"], c["level"]) for c in changes}
        self.assertEqual(kinds, {("registry NS", "ALERT"), ("DNSSEC", "ALERT"), ("registrar", "ALERT")})
        self.assertTrue(any("expires in 5 days" in w for w in warns))
        self.assertTrue(any("clientHold" in w for w in warns))

    def test_tidy(self):
        cfg = self.config('<zone name="example.com" source="probe"/>', extra="<tidy_ports>9</tidy_ports>")
        snap = zb.parse_zone_file(
            '@ 300 MX 10 mail\n@ 300 TXT "v=spf1 mx -all"\n@ 300 TXT "v=spf1 -all"\n'
            "old 300 CNAME gone-app.azurewebsites.net.\nlan 300 A 10.0.0.5\nmail 300 A 192.0.2.2\n"
            "s1._domainkey 300 CNAME dkim.sender.example.\ns2._domainkey 300 CNAME nokey.sender.example.\n"
            "busy 300 CNAME flaky.example.\n",
            ZONE,
        )

        class FakeLookup:
            def values(self, name, t):
                if name.startswith("gone-app"):
                    raise zb.DNSError("%s does not exist" % name)
                if name.startswith("flaky"):
                    raise zb.DNSError("%s %s: SERVFAIL" % (name, t))
                if name.startswith("dkim.") and t == "TXT":
                    return ['"v=DKIM1; p=x"']
                return []

            def ips(self, host):
                return []

        with mock.patch.object(zb, "tcp_open", return_value=False):
            items = zb.tidy(cfg, cfg.zones[0], snap, FakeLookup())
        got = {(i["name"], i["severity"]) for i in items}
        self.assertIn(("old." + ZONE, "high"), got)  # takeover risk
        self.assertIn(("lan." + ZONE, "medium"), got)  # private address
        self.assertIn(("mail." + ZONE, "medium"), got)  # answers on no port
        self.assertIn((ZONE, "high"), got)  # two SPF records; MX host has no address
        self.assertIn(("_dmarc." + ZONE, "low"), got)
        self.assertNotIn(("s1._domainkey." + ZONE, "medium"), got)  # a DKIM target only needs TXT
        self.assertIn(("s2._domainkey." + ZONE, "medium"), got)
        self.assertFalse(any(n == "busy." + ZONE for n, _ in got))  # SERVFAIL proves nothing


class TestReport(Base):
    def test_sample_report(self):
        cfg = self.config('<zone name="example.com" source="probe"/>')
        st = zb.sample_status(cfg)
        page = zb.report_html(st)
        for word in ("1 alert", "ALERT", "NEW", "Tidy report", "take over", "Zonebox"):
            self.assertIn(word, page)
        self.assertIn("mx.attacker.example", zb.report_text(st))
        self.assertTrue(st["subject"].startswith("[test] Zonebox for TEST_BOX"))


if __name__ == "__main__":
    unittest.main()
