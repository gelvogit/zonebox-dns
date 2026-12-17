#!/usr/bin/env python3
"""Zonebox - nightly DNS zone copies: compares each zone with the night before and sends one email.

Zonebox reads every zone in zones.xml (through the DNS host's API, a zone transfer, or by looking up a list of
names), saves it as a standard zone file, compares it with the last copy, checks the domain at its registry, and
sends one email: what changed, and what looks like trouble. Exit code = the number of ALERTs and errors.

Python 3.8+, standard library only (it has its own small DNS client). Run `zonebox.py --help`.
"""

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import re
import shlex
import shutil
import smtplib
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formataddr, formatdate

try:
    import fcntl  # Linux, macOS
except ImportError:  # Windows
    fcntl = None

VERSION = "0.1.0"
WORKERS = 8  # DNS questions in flight at once (name servers are often 200 ms away)
HERE = os.path.dirname(os.path.realpath(__file__))
UA = "zonebox/%s (+https://github.com/gelvogit/zonebox-dns)" % VERSION
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")  # the label
VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")  # .env variable names
ZONE_RE = re.compile(r"^(?=.{1,253}\.?$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z0-9-]{2,63}\.?$")
TRUE_WORDS, FALSE_WORDS = {"y", "yes", "true", "1"}, {"n", "no", "false", "0"}
EMAIL_MODES = ("always", "on_change", "never")
SOURCES = ("api", "axfr", "probe")
PROVIDERS = ("linode",)
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")

# Levels, most serious first
ALERT, ERROR, WARN, CHANGE, NEW = "ALERT", "ERROR", "WARN", "CHANGE", "NEW"

# Elements and attributes Zonebox knows: anything else in zones.xml is refused (a typo would otherwise be ignored)
XML_ELEMENTS = {
    "zonebox": {"config", "zone"},
    "config": {
        "label",
        "data_dir",
        "log_dir",
        "email",
        "env_file",
        "git",
        "watch_existing",
        "tidy_day",
        "tidy_ports",
        "resolver",
        "expiry_warn_days",
        "timeout",
        "log_max_kb",
        "log_keep",
    },
    "zone": {"name", "watch", "ignore"},
}
XML_ATTRS = {"zone": {"name", "source", "provider", "token", "server", "tsig", "discover", "enabled"}}

# Names looked up in every probe zone (as well as the seed, your <name>s and what crt.sh finds)
COMMON_NAMES = (
    "@ www mail webmail smtp imap pop pop3 mx mx1 mx2 autodiscover autoconfig _dmarc selector1._domainkey "
    "selector2._domainkey google._domainkey default._domainkey k1._domainkey s1._domainkey s2._domainkey "
    "mandrill._domainkey zoho._domainkey ftp sftp vpn vpn2 remote rdweb rds gateway owa exchange outlook "
    "enterpriseregistration enterpriseenrollment lyncdiscover sip msoid _sip._tls _sipfederationtls._tcp "
    "_autodiscover._tcp portal intranet extranet api app apps dev test staging uat demo shop store blog news "
    "cpanel whm webdisk ns ns1 ns2 dns admin secure login sso adfs sts fs support help status cdn static "
    "img images files cloud docs wiki crm erp hr citrix firewall fw router server backup m mobile"
).split()

# Record types: name <-> number
TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15, "TXT": 16, "RP": 17, "AAAA": 28,
    "LOC": 29, "SRV": 33, "NAPTR": 35, "DNAME": 39, "OPT": 41, "DS": 43, "SSHFP": 44, "RRSIG": 46, "NSEC": 47,
    "DNSKEY": 48, "NSEC3": 50, "NSEC3PARAM": 51, "TLSA": 52, "CDS": 59, "CDNSKEY": 60, "SVCB": 64, "HTTPS": 65,
    "SPF": 99, "TSIG": 250, "AXFR": 252, "ANY": 255, "URI": 256, "CAA": 257,
}  # fmt: skip
TYPE_NAMES = {v: k for k, v in TYPES.items()}
CLASS_IN, CLASS_ANY = 1, 255
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH",
          16: "BADSIG", 17: "BADKEY", 18: "BADTIME"}  # fmt: skip
NOISE_TYPES = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "TSIG", "OPT"}  # signatures etc: change daily, not records
VOLATILE_TYPES = {"DNSKEY", "CDS", "CDNSKEY"}  # change on key rollovers: a CHANGE, never an ALERT
NAME_TYPES = {"NS", "CNAME", "PTR", "DNAME"}  # rdata is one domain name
TYPE_ORDER = ["SOA", "NS", "A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA"]
APEX_TYPES = ["SOA", "NS", "A", "AAAA", "MX", "TXT", "CAA", "DNSKEY"]
HOST_TYPES = ["A", "AAAA", "MX", "TXT", "CAA"]
# CNAME targets someone else could register if the resource behind them is deleted (subdomain takeover)
TAKEOVER_SUFFIXES = (
    ".azurewebsites.net.", ".cloudapp.net.", ".cloudapp.azure.com.", ".trafficmanager.net.", ".blob.core.windows.net.",
    ".azureedge.net.", ".herokuapp.com.", ".herokudns.com.", ".github.io.", ".s3.amazonaws.com.",
    ".s3-website.", ".elasticbeanstalk.com.", ".cloudfront.net.", ".netlify.app.", ".vercel.app.", ".pages.dev.",
    ".surge.sh.", ".bitbucket.io.", ".ghost.io.", ".myshopify.com.", ".wordpress.com.", ".pantheonsite.io.",
    ".zendesk.com.", ".fastly.net.", ".helpscoutdocs.com.", ".readme.io.", ".unbouncepages.com.",
)  # fmt: skip


class ZoneboxError(Exception):
    pass


class DNSError(Exception):
    pass


# =============================================================================================== DNS client
def norm_name(name):
    """Lower case, absolute (trailing dot)."""
    n = (name or "").strip().lower()
    return n if n.endswith(".") else n + "."


def absolutize(name, origin):
    """A zone-file name -> absolute: @ is the origin; a name without a trailing dot is relative to the origin."""
    name = name.strip()
    if name == "@":
        return norm_name(origin)
    if name.endswith("."):
        return name.lower()
    origin = norm_name(origin)
    return name.lower() + ("." + origin if origin != "." else ".")


def in_zone(name, zone):
    return name == zone or name.endswith("." + zone)


def relative(name, zone):
    """www.example.com. -> www, example.com. -> @ (for display)."""
    if name == zone:
        return "@"
    return name[: -len(zone) - 1] if name.endswith("." + zone) else name


def encode_name(name):
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = b""
    for label in name.split("."):
        try:
            b = label.encode("ascii")
        except UnicodeEncodeError:
            raise DNSError("%r: names must be ASCII (use the xn-- form)" % name) from None
        if not 0 < len(b) < 64:
            raise DNSError("%r has an empty or too long label" % name)
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _label_text(b):
    out = []
    for c in b:
        ch = chr(c)
        if ch in ".\\":
            out.append("\\" + ch)
        elif 0x21 <= c <= 0x7E:
            out.append(ch)
        else:
            out.append("\\%03d" % c)
    return "".join(out)


def decode_name(msg, off):
    """Read a (possibly compressed) name at off. Returns (name, offset after it)."""
    labels, end, hops = [], None, 0
    while True:
        if off >= len(msg):
            raise DNSError("message cut short in a name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DNSError("message cut short in a name")
            if end is None:
                end = off + 2
            hops += 1
            if hops > 64:
                raise DNSError("name compression loop")
            off = ((n & 0x3F) << 8) | msg[off + 1]
            continue
        if n & 0xC0:
            raise DNSError("unsupported label type")
        off += 1
        if n == 0:
            break
        labels.append(_label_text(msg[off : off + n]))
        off += n
    return (".".join(labels) + ".") if labels else ".", (end if end is not None else off)


def quote(b):
    """Bytes -> a zone-file quoted string."""
    out = ['"']
    for c in b:
        if c in (0x22, 0x5C):
            out.append("\\" + chr(c))
        elif 0x20 <= c <= 0x7E:
            out.append(chr(c))
        else:
            out.append("\\%03d" % c)
    return "".join(out) + '"'


def txt_text(data):
    """TXT content as canonical text: the strings joined, then split into 255-byte pieces (what a server does)."""
    chunks = [data[i : i + 255] for i in range(0, len(data), 255)] or [b""]
    return " ".join(quote(c) for c in chunks)


def generic(rd):
    return "\\# %d %s" % (len(rd), rd.hex().upper()) if rd else "\\# 0"


def rdata_text(t, msg, off, rdlen):
    """The rdata of one record as canonical zone-file text."""
    rd = msg[off : off + rdlen]
    tn = TYPE_NAMES.get(t, "")
    try:
        if tn == "A" and rdlen == 4:
            return str(ipaddress.IPv4Address(rd))
        if tn == "AAAA" and rdlen == 16:
            return ipaddress.IPv6Address(rd).compressed
        if tn in NAME_TYPES:
            return decode_name(msg, off)[0].lower()
        if tn == "MX":
            return "%d %s" % (struct.unpack("!H", rd[:2])[0], decode_name(msg, off + 2)[0].lower())
        if tn == "SOA":
            mname, o = decode_name(msg, off)
            rname, o = decode_name(msg, o)
            return "%s %s %d %d %d %d %d" % ((mname.lower(), rname.lower()) + struct.unpack("!5I", msg[o : o + 20]))
        if tn in ("TXT", "SPF"):
            data, i = b"", 0
            while i < rdlen:
                n = rd[i]
                data += rd[i + 1 : i + 1 + n]
                i += 1 + n
            return txt_text(data)
        if tn == "SRV":
            return "%d %d %d %s" % (struct.unpack("!3H", rd[:6]) + (decode_name(msg, off + 6)[0].lower(),))
        if tn == "CAA":
            n = rd[1]
            return "%d %s %s" % (rd[0], rd[2 : 2 + n].decode("ascii").lower(), quote(rd[2 + n :]))
        if tn in ("DS", "CDS"):
            k, a, d = struct.unpack("!HBB", rd[:4])
            return "%d %d %d %s" % (k, a, d, rd[4:].hex().upper())
        if tn in ("DNSKEY", "CDNSKEY"):
            f, p, a = struct.unpack("!HBB", rd[:4])
            return "%d %d %d %s" % (f, p, a, base64.b64encode(rd[4:]).decode())
        if tn == "TLSA":
            return "%d %d %d %s" % (rd[0], rd[1], rd[2], rd[3:].hex().upper())
        if tn == "SSHFP":
            return "%d %d %s" % (rd[0], rd[1], rd[2:].hex().upper())
        if tn == "NAPTR":
            order, pref = struct.unpack("!HH", rd[:4])
            i, strs = 4, []
            for _ in range(3):
                n = rd[i]
                strs.append(quote(rd[i + 1 : i + 1 + n]))
                i += 1 + n
            return "%d %d %s %s %s %s" % (order, pref, strs[0], strs[1], strs[2], decode_name(msg, off + i)[0].lower())
    except (struct.error, IndexError, ValueError, UnicodeDecodeError, DNSError):
        pass
    return generic(rd)


class RR:
    __slots__ = ("name", "type", "cls", "ttl", "text", "start", "rdoff", "rdlen")

    def __init__(self, name, t, cls, ttl, text, start, rdoff, rdlen):
        self.name, self.type, self.cls, self.ttl, self.text = name, t, cls, ttl, text
        self.start, self.rdoff, self.rdlen = start, rdoff, rdlen

    @property
    def tname(self):
        return TYPE_NAMES.get(self.type, "TYPE%d" % self.type)


class Message:
    def __init__(self, raw):
        if len(raw) < 12:
            raise DNSError("answer too short")
        self.raw = raw
        self.id, self.flags, qd, an, ns, ar = struct.unpack("!6H", raw[:12])
        self.rcode = self.flags & 0xF
        self.aa = bool(self.flags & 0x0400)
        self.tc = bool(self.flags & 0x0200)
        off, self.questions = 12, []
        for _ in range(qd):
            name, off = decode_name(raw, off)
            self.questions.append((name.lower(),) + struct.unpack("!HH", raw[off : off + 4]))
            off += 4
        self.answer, self.authority, self.additional = [], [], []
        for count, sect in ((an, self.answer), (ns, self.authority), (ar, self.additional)):
            for _ in range(count):
                start = off
                name, off = decode_name(raw, off)
                if off + 10 > len(raw):
                    raise DNSError("answer cut short")
                t, c, ttl, rdlen = struct.unpack("!HHIH", raw[off : off + 10])
                off += 10
                if off + rdlen > len(raw):
                    raise DNSError("answer cut short")
                text = None if t in (41, 250) else rdata_text(t, raw, off, rdlen)
                sect.append(RR(name.lower(), t, c, ttl, text, start, off, rdlen))
                off += rdlen

    def rrs(self, name, tname, section="answer"):
        t = TYPES[tname]
        return [rr for rr in getattr(self, section) if rr.type == t and rr.name == name]


def build_query(name, qtype, rd=False, edns=True, qid=None):
    qid = random.randrange(65536) if qid is None else qid
    msg = struct.pack("!6H", qid, 0x0100 if rd else 0, 1, 0, 0, 1 if edns else 0)
    msg += encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    if edns:
        msg += b"\x00" + struct.pack("!HHIH", TYPES["OPT"], 1232, 0, 0)
    return qid, msg


_ADDR_CACHE = {}


def server_addr(server, default_port=53):
    """'ns1.example.net', '192.0.2.1', '192.0.2.1:5353' or '[2001:db8::1]:53' -> (ip, port)."""
    s, port = server.strip(), default_port
    m = re.match(r"^\[(.+)\](?::(\d+))?$", s)
    if m:
        s, port = m.group(1), int(m.group(2) or port)
    elif s.count(":") == 1:
        s, p = s.split(":")
        port = int(p)
    key = (s, port)
    if key not in _ADDR_CACHE:
        try:
            ipaddress.ip_address(s)
            _ADDR_CACHE[key] = (s, port)
        except ValueError:
            try:
                infos = socket.getaddrinfo(s, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            except OSError as e:
                raise DNSError("cannot find the address of %s (%s)" % (s, e)) from None
            infos.sort(key=lambda i: i[0] != socket.AF_INET)  # IPv4 first: IPv6 is often not routed
            _ADDR_CACHE[key] = (infos[0][4][0], port)
    return _ADDR_CACHE[key]


def _family(ip):
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DNSError("connection closed")
        buf += chunk
    return buf


def _tcp_send(s, data):
    s.sendall(struct.pack("!H", len(data)) + data)


def _tcp_read(s):
    return _recv_exact(s, struct.unpack("!H", _recv_exact(s, 2))[0])


def query(server, name, tname, rd=False, timeout=4.0, tries=2):
    """Ask one server one question (UDP, then TCP if the answer is cut short). Returns a Message."""
    addr = server_addr(server)
    qtype = TYPES[tname]
    last = ""
    for _ in range(tries):
        qid, data = build_query(name, qtype, rd=rd)
        try:
            with socket.socket(_family(addr[0]), socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.connect(addr)
                s.send(data)
                deadline = time.time() + timeout
                while True:
                    raw = s.recv(65535)
                    if raw[:2] == data[:2]:
                        break
                    if time.time() > deadline:
                        raise socket.timeout()
            m = Message(raw)
            if m.tc:
                with socket.create_connection(addr, timeout) as s:
                    _tcp_send(s, data)
                    m = Message(_tcp_read(s))
            if m.questions and m.questions[0][:2] != (norm_name(name), qtype):
                raise DNSError("answer to a different question")
            return m
        except socket.timeout:
            last = "no answer in %ds" % timeout
        except (OSError, DNSError) as e:
            last = str(e)
    raise DNSError("%s: %s" % (server, last))


# ---------------------------------------------------------------------------------------------------- TSIG
TSIG_ALGS = {
    "hmac-md5": ("hmac-md5.sig-alg.reg.int.", hashlib.md5),
    "hmac-sha1": ("hmac-sha1.", hashlib.sha1),
    "hmac-sha224": ("hmac-sha224.", hashlib.sha224),
    "hmac-sha256": ("hmac-sha256.", hashlib.sha256),
    "hmac-sha384": ("hmac-sha384.", hashlib.sha384),
    "hmac-sha512": ("hmac-sha512.", hashlib.sha512),
}


class TsigKey:
    """From .env: ALGORITHM:KEYNAME:BASE64SECRET, e.g. hmac-sha256:zonebox-key:c2VjcmV0..."""

    def __init__(self, value, where="TSIG key"):
        parts = (value or "").strip().split(":", 2)
        if len(parts) != 3 or parts[0].lower() not in TSIG_ALGS:
            raise ZoneboxError(
                "%s must be ALGORITHM:KEYNAME:SECRET with ALGORITHM one of %s" % (where, ", ".join(TSIG_ALGS))
            )
        self.alg, self.digest = TSIG_ALGS[parts[0].lower()]
        self.name = norm_name(parts[1])
        try:
            self.secret = base64.b64decode(parts[2], validate=True)
        except ValueError:
            raise ZoneboxError("%s: the secret is not valid base64" % where) from None


def _time48(t):
    return struct.pack("!HI", (t >> 32) & 0xFFFF, t & 0xFFFFFFFF)


def _tsig_vars(key, signed, fudge, error=0, other=b""):
    return (
        encode_name(key.name)
        + struct.pack("!HI", CLASS_ANY, 0)
        + encode_name(key.alg)
        + _time48(signed)
        + struct.pack("!HHH", fudge, error, len(other))
        + other
    )


def tsig_sign(msg, key, now=None, fudge=300):
    """Append a TSIG record to a query. Returns (signed message, MAC)."""
    signed = int(now if now is not None else time.time())
    mac = hmac.new(key.secret, msg + _tsig_vars(key, signed, fudge), key.digest).digest()
    qid = msg[:2]
    rdata = encode_name(key.alg) + _time48(signed) + struct.pack("!HH", fudge, len(mac)) + mac + qid + b"\0\0\0\0"
    rr = encode_name(key.name) + struct.pack("!HHIH", TYPES["TSIG"], CLASS_ANY, 0, len(rdata)) + rdata
    ar = struct.unpack("!H", msg[10:12])[0] + 1
    return msg[:10] + struct.pack("!H", ar) + msg[12:] + rr, mac


def _tsig_fields(m, rr):
    raw = m.raw
    alg, o = decode_name(raw, rr.rdoff)
    hi, lo, fudge, size = struct.unpack("!HIHH", raw[o : o + 10])
    o += 10
    mac = raw[o : o + size]
    o += size
    orig_id, error, olen = struct.unpack("!HHH", raw[o : o + 6])
    return alg.lower(), (hi << 32) | lo, fudge, mac, orig_id, error, raw[o + 6 : o + 6 + olen]


class TsigVerifier:
    """Checks the signatures on a (multi-message) zone transfer answer, RFC 8945 section 5.3."""

    def __init__(self, key, request_mac):
        self.key, self.prior, self.pending, self.first, self.unsigned = key, request_mac, b"", True, 0

    def feed(self, m):
        rr = m.additional[-1] if m.additional and m.additional[-1].type == TYPES["TSIG"] else None
        if rr is None:
            if self.first:
                raise DNSError("the answer is not signed (TSIG); is the key set up on the server?")
            self.pending += m.raw
            self.unsigned += 1
            if self.unsigned > 99:
                raise DNSError("more than 99 unsigned messages in a row (TSIG)")
            return
        alg, signed, fudge, mac, orig_id, error, other = _tsig_fields(m, rr)
        if error:
            raise DNSError("the server refused the TSIG key: %s" % RCODES.get(error, error))
        if rr.name != self.key.name or alg != self.key.alg:
            raise DNSError("the answer is signed with a different key (%s %s)" % (rr.name, alg))
        body = m.raw[: rr.start]
        ar = struct.unpack("!H", body[10:12])[0] - 1
        body = struct.pack("!H", orig_id) + body[2:10] + struct.pack("!H", ar) + body[12:]
        data = struct.pack("!H", len(self.prior)) + self.prior + self.pending + body
        if self.first:
            data += _tsig_vars(self.key, signed, fudge, error, other)
        else:
            data += _time48(signed) + struct.pack("!H", fudge)
        if not hmac.compare_digest(hmac.new(self.key.secret, data, self.key.digest).digest(), mac):
            raise DNSError("the TSIG signature on the answer does not match (wrong key or secret?)")
        if abs(time.time() - signed) > fudge:
            raise DNSError("the TSIG time is %ds off: check this server's clock" % abs(time.time() - signed))
        self.prior, self.pending, self.first, self.unsigned = mac, b"", False, 0

    def finish(self):
        if self.first or self.pending:
            raise DNSError("the end of the zone transfer is not signed (TSIG)")


def axfr(server, zone, key=None, timeout=30.0):
    """Zone transfer: every record in the zone, read-only. Returns a list of RRs (the closing SOA left out)."""
    addr = server_addr(server)
    qid, data = build_query(zone, TYPES["AXFR"], edns=False)
    verifier = None
    if key:
        data, mac = tsig_sign(data, key)
        verifier = TsigVerifier(key, mac)
    records, soas = [], 0
    try:
        with socket.create_connection(addr, timeout) as s:
            s.settimeout(timeout)
            _tcp_send(s, data)
            while soas < 2:
                m = Message(_tcp_read(s))
                if m.id != qid:
                    raise DNSError("answer with the wrong id")
                if m.rcode == 9 and key:
                    raise DNSError(
                        "zone transfer refused (NOTAUTH): the server did not accept the TSIG key name or secret"
                    )
                if m.rcode:
                    raise DNSError("zone transfer refused (%s)" % RCODES.get(m.rcode, m.rcode))
                if verifier:
                    verifier.feed(m)
                if not m.answer:
                    raise DNSError("empty zone transfer message")
                for rr in m.answer:
                    if not records and rr.type != TYPES["SOA"]:
                        raise DNSError("zone transfer does not start with SOA")
                    if rr.type == TYPES["SOA"]:
                        soas += 1
                        if soas == 2:
                            break
                    records.append(rr)
        if verifier:
            verifier.finish()
    except socket.timeout:
        raise DNSError("%s: zone transfer timed out" % server) from None
    except OSError as e:
        raise DNSError("%s: %s" % (server, e)) from None
    return records


# ------------------------------------------------------------------------------------------- recursive lookups
def system_resolvers():
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    out.append(parts[1])
    except OSError:
        pass
    return out or ["1.1.1.1", "8.8.8.8"]


class Lookup:
    """Recursive questions through a resolver, with a small cache."""

    def __init__(self, resolvers, timeout=4.0):
        self.resolvers, self.timeout, self.cache = list(resolvers), timeout, {}

    def ask(self, name, tname):
        key = (norm_name(name), tname)
        if key not in self.cache:
            last = None
            for r in self.resolvers:
                try:
                    self.cache[key] = query(r, name, tname, rd=True, timeout=self.timeout)
                    break
                except DNSError as e:
                    last = e
            else:
                raise DNSError("no resolver answered (%s)" % last)
        return self.cache[key]

    def values(self, name, tname):
        """The values for name/type, following CNAMEs. Empty list if none; NXDOMAIN raises."""
        m = self.ask(name, tname)
        if m.rcode == 3:
            raise DNSError("%s does not exist" % name)
        if m.rcode:
            raise DNSError("%s %s: %s" % (name, tname, RCODES.get(m.rcode, m.rcode)))
        return sorted({rr.text for rr in m.answer if rr.type == TYPES[tname]})

    def ns_of(self, zone):
        m = self.ask(zone, "NS")
        return sorted({rr.text for rr in m.answer if rr.type == TYPES["NS"] and rr.name == zone})

    def ips(self, host):
        out = []
        for t in ("A", "AAAA"):
            try:
                out += self.values(host, t)
            except DNSError:
                pass
        return out


def auth_servers(zone, lookup, override=None):
    """The zone's own name servers as [(hostname, ip)], IPv4 first."""
    hosts = override or lookup.ns_of(zone)
    if not hosts:
        raise DNSError("%s has no name servers (is the domain registered?)" % zone)
    out = []
    for h in hosts:
        if re.match(r"^[\d.]+(:\d+)?$|^\[", h):  # an address given in the config
            out.append((h, h))
            continue
        ips = [ip for ip in lookup.ips(h) if ":" not in ip] or lookup.ips(h)
        out += [(h.rstrip("."), ip) for ip in ips[:1]]
    if not out:
        raise DNSError("cannot find the address of any name server of %s" % zone)
    return out


# ================================================================================================ zone data
class RRset:
    __slots__ = ("ttl", "values")

    def __init__(self, ttl, values):
        self.ttl, self.values = ttl, set(values)

    def __eq__(self, other):
        return isinstance(other, RRset) and self.ttl == other.ttl and self.values == other.values


def add(snap, owner, tname, ttl, value):
    if tname in NOISE_TYPES:
        return
    key = (owner, tname)
    if key in snap:
        snap[key].values.add(value)
        snap[key].ttl = min(snap[key].ttl, ttl)
    else:
        snap[key] = RRset(ttl, {value})


def sort_key(zone):
    def k(item):
        owner, t = item[0] if isinstance(item, tuple) and isinstance(item[0], tuple) else item
        return (owner != zone, owner.split(".")[::-1], TYPE_ORDER.index(t) if t in TYPE_ORDER else 99, t)

    return k


def zone_text(zone, snap, header):
    lines = ["; " + h for h in header] + [""]
    for owner, t in sorted(snap, key=sort_key(zone)):
        rs = snap[(owner, t)]
        for v in sorted(rs.values):
            lines.append("%s\t%d\tIN\t%s\t%s" % (owner, rs.ttl, t, v))
    return "\n".join(lines) + "\n"


def count_records(snap):
    return sum(len(rs.values) for rs in snap.values())


# ------------------------------------------------------------------------------------- zone file reading
def _tokens(text):
    """Zone-file text -> [(tokens, starts_with_blank)], joining ( ... ) lines. Quoted tokens are ('q', bytes)."""
    out, toks, depth, blank, i, n = [], [], 0, False, 0, len(text)
    line_start = True
    while i < n:
        c = text[i]
        if line_start:
            blank = c in " \t"
            line_start = False
        if c == "\n":
            i += 1
            if depth == 0:
                if toks:
                    out.append((toks, blank))
                toks = []
                line_start = True
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == ";":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "(":
            depth += 1
            i += 1
            continue
        if c == ")":
            depth = max(depth - 1, 0)
            i += 1
            continue
        if c == '"':
            i += 1
            buf = bytearray()
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1 : i + 4].isdigit() and len(text[i + 1 : i + 4]) == 3:
                        buf.append(int(text[i + 1 : i + 4]) & 0xFF)
                        i += 4
                        continue
                    buf += text[i + 1].encode("utf-8")
                    i += 2
                    continue
                buf += text[i].encode("utf-8")
                i += 1
            i += 1
            toks.append(("q", bytes(buf)))
            continue
        j = i
        while j < n and text[j] not in ' \t\r\n;()"':
            j += 1
        toks.append(text[i:j])
        i = j
    if toks:
        out.append((toks, blank))
    return out


def parse_ttl(tok):
    """3600, 1h, 1h30m, 1d, 1w -> seconds, or None if tok is not a TTL."""
    if not isinstance(tok, str):
        return None
    if tok.isdigit():
        return int(tok)
    m = re.fullmatch(r"(?:\d+[smhdwSMHDW])+", tok)
    if not m:
        return None
    return sum(int(v) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[u.lower()]
               for v, u in re.findall(r"(\d+)([a-zA-Z])", tok))  # fmt: skip


def _plain(tok):
    return tok[1].decode("utf-8", "replace") if isinstance(tok, tuple) else tok


def _bytes(tok):
    return tok[1] if isinstance(tok, tuple) else tok.encode("utf-8")


def canon_rdata(tname, toks, origin):
    """Zone-file rdata tokens -> the same canonical text the DNS client makes."""
    p = [_plain(t) for t in toks]
    if p and p[0] == "\\#":
        return generic(bytes.fromhex("".join(p[2:])))
    if tname == "A":
        return str(ipaddress.IPv4Address(p[0]))
    if tname == "AAAA":
        return ipaddress.IPv6Address(p[0]).compressed
    if tname in NAME_TYPES:
        return absolutize(p[0], origin)
    if tname == "MX":
        return "%d %s" % (int(p[0]), absolutize(p[1], origin))
    if tname == "SRV":
        return "%d %d %d %s" % (int(p[0]), int(p[1]), int(p[2]), absolutize(p[3], origin))
    if tname == "SOA":
        nums = [parse_ttl(x) for x in p[2:7]]
        return "%s %s %d %d %d %d %d" % tuple([absolutize(p[0], origin), absolutize(p[1], origin)] + nums)
    if tname in ("TXT", "SPF"):
        return txt_text(b"".join(_bytes(t) for t in toks))
    if tname == "CAA":
        return "%d %s %s" % (int(p[0]), p[1].lower(), quote(_bytes(toks[2]) if len(toks) > 2 else b""))
    if tname in ("DS", "CDS"):
        return "%d %d %d %s" % (int(p[0]), int(p[1]), int(p[2]), "".join(p[3:]).upper())
    if tname in ("DNSKEY", "CDNSKEY"):
        key = base64.b64encode(base64.b64decode("".join(p[3:]))).decode()
        return "%d %d %d %s" % (int(p[0]), int(p[1]), int(p[2]), key)
    if tname == "TLSA":
        return "%d %d %d %s" % (int(p[0]), int(p[1]), int(p[2]), "".join(p[3:]).upper())
    if tname == "SSHFP":
        return "%d %d %s" % (int(p[0]), int(p[1]), "".join(p[2:]).upper())
    if tname == "NAPTR":
        return "%d %d %s %s %s %s" % (
            int(p[0]), int(p[1]), quote(_bytes(toks[2])), quote(_bytes(toks[3])), quote(_bytes(toks[4])),
            absolutize(p[5], origin),
        )  # fmt: skip
    return " ".join(quote(t[1]) if isinstance(t, tuple) else t for t in toks)


def parse_zone_file(text, origin):
    """A BIND-style zone file -> {(owner, type): RRset}. Handles $ORIGIN, $TTL, @, relative names, ( ), quotes."""
    origin = norm_name(origin)
    snap, default_ttl, last_owner, last_ttl = {}, None, origin, None
    for n, (toks, blank) in enumerate(_tokens(text), 1):
        first = toks[0] if isinstance(toks[0], str) else ""
        if first.upper() == "$ORIGIN":
            origin = absolutize(_plain(toks[1]), origin)
            continue
        if first.upper() == "$TTL":
            default_ttl = parse_ttl(_plain(toks[1]))
            continue
        if first.startswith("$"):
            raise ZoneboxError("zone file line %d: %s is not supported" % (n, first))
        if not blank:
            last_owner = absolutize(_plain(toks.pop(0)), origin)
        ttl = None
        for _ in range(2):
            if toks and parse_ttl(toks[0]) is not None and ttl is None:
                ttl = parse_ttl(toks.pop(0))
            elif toks and isinstance(toks[0], str) and toks[0].upper() in ("IN", "CH", "HS", "CS"):
                toks.pop(0)
        if not toks:
            raise ZoneboxError("zone file line %d: no record type" % n)
        tname = _plain(toks.pop(0)).upper()
        if tname not in TYPES and not re.fullmatch(r"TYPE\d+", tname):
            raise ZoneboxError("zone file line %d: unknown record type %s" % (n, tname))
        if ttl is None:
            ttl = default_ttl if default_ttl is not None else (last_ttl if last_ttl is not None else 3600)
        last_ttl = ttl
        try:
            value = canon_rdata(tname, toks, origin)
        except (ValueError, IndexError) as e:
            raise ZoneboxError("zone file line %d: bad %s record (%s)" % (n, tname, e)) from None
        add(snap, last_owner, tname, ttl, value)
    return snap


def read_names_list(text, zone):
    """A plain list of names (one per line, # comments) -> absolute names. None if it looks like a zone file."""
    names = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        if len(line.split()) > 1:
            return None
        names.append(absolutize(line, zone))
    return names


# ================================================================================================ sources
def http_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA, "Accept": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ZoneboxError("%s answered HTTP %d" % (urllib.parse.urlsplit(url).netloc, e.code)) from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        raise ZoneboxError("%s: %s" % (urllib.parse.urlsplit(url).netloc, reason)) from None


LINODE_API = "https://api.linode.com/v4"


def linode_pages(path, token):
    out, page, pages = [], 1, 1
    while page <= pages:
        try:
            d = http_json("%s%s?page=%d&page_size=500" % (LINODE_API, path, page), {"Authorization": "Bearer " + token})
        except ZoneboxError as e:
            if "HTTP 401" in str(e):
                raise ZoneboxError("Linode rejected the API token (expired, or no Domains read access)") from None
            raise
        out += d.get("data", [])
        pages = d.get("pages", 1)
        page += 1
    return out


def linode_zone(zone, token):
    """Every record of a Linode-hosted zone, through the API (Domains: Read Only token is enough)."""
    doms = [d for d in linode_pages("/domains", token) if norm_name(d.get("domain", "")) == zone]
    if not doms:
        raise ZoneboxError("%s is not in this Linode account (or the token cannot see it)" % zone)
    dom = doms[0]
    notes = []
    if dom.get("status") != "active":
        notes.append("Linode shows the domain as %s" % dom.get("status"))
    if dom.get("type") == "slave":
        raise ZoneboxError('%s is a secondary (slave) zone at Linode: use source="axfr" from its primary' % zone)
    zone_ttl = dom.get("ttl_sec") or 86400
    snap = {}
    for r in linode_pages("/domains/%d/records" % dom["id"], token):
        t = (r.get("type") or "").upper()
        name = (r.get("name") or "").strip().rstrip(".").lower()
        if t == "SRV" and not name.startswith("_") and r.get("service"):
            svc = "_%s._%s" % (r["service"].lstrip("_"), (r.get("protocol") or "tcp").lstrip("_"))
            name = svc + ("." + name if name else "")
        if not name or name == zone.rstrip("."):
            owner = zone
        elif name.endswith("." + zone.rstrip(".")):
            owner = name + "."
        else:
            owner = name + "." + zone
        target = (r.get("target") or "").strip()
        ttl = r.get("ttl_sec") or zone_ttl
        fq = norm_name(target) if target else zone
        if t in ("A", "AAAA"):
            value = canon_rdata(t, [target], zone)
        elif t in ("CNAME", "NS"):
            value = fq
        elif t == "MX":
            value = "%d %s" % (r.get("priority") or 0, fq)
        elif t == "SRV":
            value = "%d %d %d %s" % (r.get("priority") or 0, r.get("weight") or 0, r.get("port") or 0, fq)
        elif t == "TXT":
            if len(target) >= 2 and target[0] == target[-1] == '"':
                target = target[1:-1]
            value = txt_text(target.encode("utf-8"))
        elif t == "CAA":
            value = "0 %s %s" % ((r.get("tag") or "issue").lower(), quote(target.encode("utf-8")))
        else:
            value = target
        add(snap, owner, t, ttl, value)
    return snap, notes


def crtsh_names(zone, timeout=60):
    """Names under the zone found in certificate transparency logs (crt.sh)."""
    d = http_json("https://crt.sh/?q=%s&output=json" % urllib.parse.quote("%." + zone.rstrip(".")), timeout=timeout)
    names = set()
    for row in d:
        for n in (row.get("name_value") or "").split("\n"):
            n = norm_name(n.strip().lstrip("*.")) if n.strip() else ""
            if n and in_zone(n, zone) and re.fullmatch(r"[a-z0-9_.-]+\.", n):
                names.add(n)
    return sorted(names)


def pmap(fn, items):
    """fn over items, WORKERS at a time, results in order. Exceptions are returned, not raised."""

    def safe(x):
        try:
            return fn(x)
        except Exception as e:  # noqa: BLE001 - handed back to the caller
            return e

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(safe, items))


def probe_zone(zone, server, names, trusted, timeout=4.0):
    """Look up each name at one of the zone's own name servers. Returns (snapshot, unknown names, wildcard)."""
    snap, unknown, cuts = {}, [], set()

    def ask(name, t):
        return query(server, name, t, timeout=timeout)

    wild = set()
    m = ask("zbx-%08x.%s" % (random.randrange(1 << 32), zone), "A")
    if m.rcode == 0:
        wild = {rr.text for rr in m.answer if rr.type == TYPES["A"]}
    names = sorted({n for n in names if in_zone(n, zone)}, key=lambda x: (len(x), x))
    # 1. Does each name exist? Is it a CNAME, or delegated to other name servers?
    hosts = []
    for name, m in zip(names, pmap(lambda n: ask(n, "CNAME"), names)):
        if isinstance(m, Exception) or m.rcode not in (0, 3):
            unknown.append(name)
        elif m.rcode == 3:
            continue
        elif m.rrs(name, "CNAME"):
            for rr in m.rrs(name, "CNAME"):
                add(snap, name, "CNAME", rr.ttl, rr.text)
        else:
            deleg = [rr for rr in m.authority if rr.type == TYPES["NS"] and rr.name != zone]
            if deleg and not m.aa:
                cuts.add(deleg[0].name)
                for rr in deleg:
                    add(snap, deleg[0].name, "NS", rr.ttl, rr.text)
            else:
                hosts.append(name)
    hosts = [n for n in hosts if not any(in_zone(n, c) for c in cuts)]
    unknown = [n for n in unknown if not any(in_zone(n, c) for c in cuts)]
    # 2. Every record type of each name that exists
    jobs = [
        (n, t)
        for n in hosts
        for t in (APEX_TYPES if n == zone else HOST_TYPES + (["SRV"] if n.startswith("_") else []))
    ]
    found = {}
    for (name, t), m in zip(jobs, pmap(lambda j: ask(j[0], j[1]), jobs)):
        if isinstance(m, Exception):
            unknown.append(name)
            continue
        found.setdefault(name, {})[t] = m.rrs(name, t)
    for name in hosts:
        if name in unknown:
            continue
        recs = {t: rrs for t, rrs in found.get(name, {}).items() if rrs}
        if wild and name not in trusted and set(recs) <= {"A"} and {rr.text for rr in recs.get("A", [])} == wild:
            continue  # only the wildcard answering
        for t, rrs in recs.items():
            for rr in rrs:
                add(snap, name, t, rr.ttl, rr.text)
    return snap, sorted(set(unknown)), bool(wild)


# ================================================================================================ config
def load_env(path):
    """Read KEY=VALUE lines (optional quotes, # comments). Values are never printed."""
    env = {}
    if not path or not os.path.exists(path):
        return env
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if k.startswith("export "):
                k = k[7:].strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            env[k] = v
    return env


def check_private(path, what, secret=False):
    """Refuse a config or .env that other users could change; warn if a secrets file is readable by others."""
    if os.name != "posix":
        return None
    st = os.stat(path)
    if st.st_uid not in (0, os.getuid()):
        raise ZoneboxError("%s %s is owned by another user (uid %d)" % (what, path, st.st_uid))
    if st.st_mode & 0o022:
        raise ZoneboxError(
            "%s %s can be changed by other users (mode %03o): run chmod go-w %s"
            % (what, path, st.st_mode & 0o777, shlex.quote(path))
        )
    if secret and st.st_mode & 0o044:
        return "%s %s can be read by other users (mode %03o): run chmod 600 on it" % (what, path, st.st_mode & 0o777)
    return None


def _text(node, tag, default=""):
    el = node.find(tag) if node is not None else None
    return (el.text or "").strip() if el is not None and el.text is not None else default


def _int(node, tag, default):
    v = _text(node, tag)
    try:
        n = int(v) if v != "" else default
    except ValueError:
        raise ZoneboxError("<%s> must be a whole number, got %r" % (tag, v)) from None
    if n < 0:
        raise ZoneboxError("<%s> cannot be negative" % tag)
    return n


def parse_bool(value, where, default=False):
    v = (value or "").strip().lower()
    if not v:
        return default
    if v in TRUE_WORDS:
        return True
    if v in FALSE_WORDS:
        return False
    raise ZoneboxError("%s must be yes or no, got %r" % (where, value))


def check_elements(node, path=""):
    here = "%s<%s>" % (path, node.tag)
    for attr in node.attrib:
        if attr not in XML_ATTRS.get(node.tag, set()):
            raise ZoneboxError("unknown attribute %s=%r on %s" % (attr, node.attrib[attr], here))
    allowed = XML_ELEMENTS.get(node.tag, set())
    for child in node:
        if not isinstance(child.tag, str):
            continue
        if child.tag not in allowed:
            hint = ""
            if child.tag.lower().startswith(("smtp", "email_", "token", "password", "secret")):
                hint = ": secrets go in .env (see .env.example)"
            elif not allowed:
                hint = ": <%s> takes plain text" % node.tag
            raise ZoneboxError("unknown element <%s> in %s%s" % (child.tag, here, hint))
        check_elements(child, here)


class Zone:
    def __init__(self, node, env):
        self.name = norm_name(node.get("name", ""))
        if not ZONE_RE.match(self.name):
            raise ZoneboxError('every <zone> needs a name="example.com" (got %r)' % node.get("name", ""))
        w = "zone %s" % self.name
        self.enabled = parse_bool(node.get("enabled"), "enabled= of " + w, default=True)
        self.source = (node.get("source") or "").strip().lower()
        if self.source not in SOURCES:
            raise ZoneboxError('%s needs source="%s"' % (w, '", "'.join(SOURCES)))
        self.provider = (node.get("provider") or "").strip().lower()
        self.token_var = (node.get("token") or "").strip()
        self.token = None
        if self.source == "api":
            if self.provider not in PROVIDERS:
                raise ZoneboxError('%s: source="api" needs provider="%s"' % (w, '", "'.join(PROVIDERS)))
            self.token_var = self.token_var or "LINODE_TOKEN"
            if not VAR_RE.match(self.token_var):
                raise ZoneboxError("%s: token= is the NAME of a variable in .env, got %r" % (w, self.token_var))
            self.token = env.get(self.token_var, "").strip()
        elif self.provider or node.get("token"):
            raise ZoneboxError('%s: provider= and token= are only for source="api"' % w)
        self.servers = [s.strip() for s in (node.get("server") or "").split(",") if s.strip()]
        self.tsig_var = (node.get("tsig") or "").strip()
        self.tsig = None
        if self.tsig_var:
            if self.source != "axfr":
                raise ZoneboxError('%s: tsig= is only for source="axfr"' % w)
            if not VAR_RE.match(self.tsig_var):
                raise ZoneboxError("%s: tsig= is the NAME of a variable in .env, got %r" % (w, self.tsig_var))
            if env.get(self.tsig_var):
                self.tsig = TsigKey(env[self.tsig_var], "%s in .env" % self.tsig_var)
        self.discover = (node.get("discover") or ("crtsh" if self.source == "probe" else "no")).strip().lower()
        if self.discover not in ("crtsh", "no"):
            raise ZoneboxError('%s: discover= must be "crtsh" or "no"' % w)
        self.names = [absolutize((n.text or "").strip(), self.name) for n in node.findall("name") if n.text]
        self.watch = {absolutize((n.text or "").strip(), self.name) for n in node.findall("watch") if n.text}
        self.ignore = {absolutize((n.text or "").strip(), self.name) for n in node.findall("ignore") if n.text}

    def describe(self):
        if self.source == "api":
            return "api (%s)" % self.provider
        if self.source == "axfr":
            return "axfr%s" % (" + TSIG" if self.tsig_var else "")
        return "probe%s" % (" + crt.sh" if self.discover == "crtsh" else "")


class Config:
    """zones.xml (what to watch) + .env (API tokens, TSIG keys, the email login)."""

    def __init__(self, xml_path, env_path=None, check_perms=True):
        self.path = os.path.abspath(xml_path)
        self.warnings = []
        if not os.path.exists(self.path):
            raise ZoneboxError("no config at %s (copy zones.example.xml)" % self.path)
        if check_perms:
            check_private(self.path, "config")
        try:
            root = ET.parse(self.path).getroot()
        except (OSError, ET.ParseError) as e:
            raise ZoneboxError("cannot read %s: %s" % (self.path, e)) from None
        if root.tag != "zonebox":
            raise ZoneboxError("%s: the top element must be <zonebox>, not <%s>" % (self.path, root.tag))
        check_elements(root)
        c = root.find("config")
        if c is None:
            raise ZoneboxError("%s has no <config> section" % self.path)
        self.label = _text(c, "label")
        if not NAME_RE.match(self.label):
            raise ZoneboxError("<label> must be letters, digits, - and _ (got %r)" % self.label)
        self.data_dir = os.path.normpath(_text(c, "data_dir") or "/var/lib/zonebox")
        self.log_dir = os.path.normpath(_text(c, "log_dir") or "/var/log/zonebox")
        for tag, p in (("data_dir", self.data_dir), ("log_dir", self.log_dir)):
            if not os.path.isabs(p):
                raise ZoneboxError("<%s> must be an absolute path, got %r" % (tag, p))
        self.email_mode = (_text(c, "email") or "always").lower()
        if self.email_mode not in EMAIL_MODES:
            raise ZoneboxError("<email> must be one of %s, got %r" % (", ".join(EMAIL_MODES), self.email_mode))
        self.git = parse_bool(_text(c, "git"), "<git>", default=False)
        self.watch_existing = parse_bool(_text(c, "watch_existing"), "<watch_existing>", default=True)
        self.tidy_day = (_text(c, "tidy_day") or "sunday").lower()
        if self.tidy_day not in DAYS + ("daily", "never"):
            raise ZoneboxError("<tidy_day> must be a day (monday...sunday), daily or never")
        try:
            self.tidy_ports = [int(p) for p in (_text(c, "tidy_ports") or "80,443,25").split(",") if p.strip()]
        except ValueError:
            raise ZoneboxError("<tidy_ports> must be port numbers, e.g. 80,443,25") from None
        self.resolvers = [r.strip() for r in _text(c, "resolver").split(",") if r.strip()] or system_resolvers()
        self.expiry_warn_days = _int(c, "expiry_warn_days", 30)
        self.timeout = float(_int(c, "timeout", 4) or 4)
        self.log_max_bytes = max(_int(c, "log_max_kb", 1024), 1) * 1024
        self.log_keep = _int(c, "log_keep", 5)

        env_file = _text(c, "env_file")
        self.env_path = env_path or env_file or os.path.join(os.path.dirname(self.path), ".env")
        if os.path.exists(self.env_path) and check_perms:
            w = check_private(self.env_path, ".env", secret=True)
            if w:
                self.warnings.append(w)
        env = load_env(self.env_path)
        self.zones = [Zone(n, env) for n in root.findall("zone")]
        if not self.zones:
            raise ZoneboxError("%s has no <zone> to watch" % self.path)
        seen = set()
        for z in self.zones:
            if z.name in seen:
                raise ZoneboxError("zone %s is listed twice" % z.name)
            seen.add(z.name)
        port = env.get("SMTP_PORT", "").strip() or "587"
        if not port.isdigit():
            raise ZoneboxError("SMTP_PORT in .env must be a number, got %r" % port)
        self.email = {
            "server": env.get("SMTP_HOST", "").strip(),
            "port": int(port),
            "secure": env.get("SMTP_SECURE", "").strip().lower(),
            "auth": parse_bool(env.get("SMTP_AUTH"), "SMTP_AUTH in .env", default=True),
            "username": env.get("SMTP_USERNAME", "").strip(),
            "password": env.get("SMTP_PASSWORD", ""),
            "to": env.get("EMAIL_TO", "").strip(),
            "from": env.get("EMAIL_FROM", "").strip(),
            "from_name": env.get("EMAIL_FROM_NAME", "").strip() or "Zonebox",
        }
        if self.email["secure"] not in ("", "tls", "ssl"):
            raise ZoneboxError("SMTP_SECURE in .env must be tls, ssl or empty, got %r" % self.email["secure"])

    def email_ready(self):
        e = self.email
        return bool(e["server"] and e["to"] and e["from"])

    def zone_file(self, zone):
        return os.path.join(self.data_dir, "zones", zone.rstrip(".") + ".zone")

    def state_file(self, zone):
        return os.path.join(self.data_dir, "state", zone.rstrip(".") + ".json")


# =============================================================================================== storage
def write_atomic(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def load_snapshot(cfg, zone):
    p = cfg.zone_file(zone)
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return parse_zone_file(f.read(), zone)


def load_state(cfg, zone):
    try:
        with open(cfg.state_file(zone)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def git(cfg, *args):
    return subprocess.run(
        ["git", "-C", cfg.data_dir] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60
    )


def git_commit(cfg, message):
    """Commit data_dir if <git>yes</git>. Returns None, or what went wrong."""
    if not shutil.which("git"):
        return "<git>yes</git> but git is not installed"
    if not os.path.isdir(os.path.join(cfg.data_dir, ".git")):
        for args in (("init", "-q"), ("config", "user.name", "Zonebox"), ("config", "user.email", "zonebox@localhost")):
            r = git(cfg, *args)
            if r.returncode:
                return "git %s: %s" % (args[0], r.stdout.decode()[:200])
    git(cfg, "add", "-A")
    if git(cfg, "diff", "--cached", "--quiet").returncode == 0:
        return None
    r = git(cfg, "commit", "-q", "-m", message)
    return "git commit: %s" % r.stdout.decode()[:200] if r.returncode else None


# ================================================================================================ checks
def is_watched(cfg, z, owner, old_names, mx_hosts):
    if owner in z.watch:
        return True
    if cfg.watch_existing:
        return owner in old_names
    return (
        owner == z.name
        or owner in {"www." + z.name, "mail." + z.name, "autodiscover." + z.name, "_dmarc." + z.name}
        or owner.endswith("._domainkey." + z.name)
        or owner in mx_hosts
    )


def critical(tname, values):
    if tname in ("A", "AAAA", "CNAME", "MX", "NS", "CAA", "SRV", "DNAME"):
        return True
    if tname in ("TXT", "SPF"):
        return any(re.search(r"v=(spf1|dmarc1|dkim1)", v, re.I) for v in values)
    return False


def soa_key(v):
    p = v.split()
    return " ".join(p[:2] + p[3:]) if len(p) == 7 else v  # the serial changes with every edit: not a change


def diff(cfg, z, old, new, ttls=True):
    """Compare two snapshots -> list of changes, each with a level. ttls=False: TTL-only differences don't count
    (looked-up TTLs can count down in the name servers' own caches)."""
    changes = []
    old_names = {o for o, _ in old}
    mx_hosts = {v.split()[-1] for (o, t), rs in old.items() if t == "MX" for v in rs.values}
    for key in sorted(set(old) | set(new), key=sort_key(z.name)):
        owner, t = key
        if owner in z.ignore:
            continue
        o, n = old.get(key), new.get(key)
        if o == n:
            continue
        if t == "SOA" and o and n and {soa_key(v) for v in o.values} == {soa_key(v) for v in n.values}:
            continue
        watched = is_watched(cfg, z, owner, old_names, mx_hosts)
        if o is None:
            kind = "added"
            if owner not in old_names:
                level = NEW
            else:
                level = ALERT if watched and critical(t, n.values) else CHANGE
        elif n is None:
            kind, level = "removed", ALERT if watched else CHANGE
        elif o.values == n.values:
            if not ttls:
                continue
            kind, level = "ttl", CHANGE
        else:
            kind, level = "changed", ALERT if watched else CHANGE
        if level == ALERT and (t in VOLATILE_TYPES or owner.startswith("_acme-challenge.") or t == "SOA"):
            level = CHANGE
        changes.append(
            {
                "level": level,
                "zone": z.name,
                "name": owner,
                "type": t,
                "kind": kind,
                "before": sorted(o.values - (n.values if n else set())) if o else [],
                "after": sorted(n.values - (o.values if o else set())) if n else [],
                "same": len(o.values & n.values) if o and n else 0,
                "ttl_before": o.ttl if o else None,
                "ttl_after": n.ttl if n else None,
            }
        )
    return changes


def parent_zone(zone, lookup):
    labels = zone.rstrip(".").split(".")
    for i in range(1, len(labels)):
        cand = ".".join(labels[i:]) + "."
        ns = lookup.ns_of(cand)
        if ns:
            return cand, ns
    raise DNSError("cannot find the registry for %s" % zone)


def registry_check(zone, lookup, timeout=4.0):
    """Ask the parent zone's own servers (e.g. the .com servers) where the domain points, and whether it has DS."""
    parent, servers = parent_zone(zone, lookup)
    last = None
    for host in servers[:4]:
        try:
            ips = [ip for ip in lookup.ips(host) if ":" not in ip]
            if not ips:
                continue
            m = query(ips[0], zone, "NS", timeout=timeout)
            if m.rcode == 3:
                return {"parent": parent, "ns": [], "ds": False, "registered": False}
            ns = sorted({rr.text for rr in m.answer + m.authority if rr.type == TYPES["NS"] and rr.name == zone})
            ds = query(ips[0], zone, "DS", timeout=timeout).rrs(zone, "DS")
            return {"parent": parent, "ns": ns, "ds": bool(ds), "registered": True}
        except DNSError as e:
            last = e
    raise DNSError("no %s server answered (%s)" % (parent, last))


def rdap(zone, timeout=15):
    """Registrar, expiry and status from RDAP (the modern WHOIS)."""
    d = http_json("https://rdap.org/domain/" + zone.rstrip("."), {"Accept": "application/rdap+json"}, timeout)
    registrar = ""
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
            registrar = registrar or ent.get("handle", "")
    expiry = ""
    for ev in d.get("events", []):
        if ev.get("eventAction") == "expiration":
            expiry = (ev.get("eventDate") or "")[:10]
    return {"registrar": registrar, "expiry": expiry, "status": sorted(d.get("status", []))}


BAD_STATUS = ("hold", "pendingdelete", "redemptionperiod", "inactive")


def hijack_checks(cfg, z, state, lookup, now):
    """Registry name servers, DNSSEC at the registry, registrar and expiry. Returns (changes, warnings, notes)."""
    changes, warns, notes = [], [], []

    def change(level, what, before, after):
        changes.append(
            {"level": level, "zone": z.name, "name": z.name, "type": what, "kind": "changed",
             "before": before, "after": after, "ttl_before": None, "ttl_after": None}
        )  # fmt: skip

    try:
        reg = registry_check(z.name, lookup, cfg.timeout)
        old = state.get("registry")
        if not reg["registered"]:
            change(ALERT, "registry", ["registered"], ["NOT REGISTERED at %s" % reg["parent"]])
        elif old:
            if old.get("ns") != reg["ns"]:
                change(ALERT, "registry NS", old.get("ns", []), reg["ns"])
            if old.get("ds") and not reg["ds"]:
                change(ALERT, "DNSSEC", ["signed (DS at %s)" % reg["parent"]], ["not signed"])
            elif reg["ds"] and not old.get("ds"):
                change(CHANGE, "DNSSEC", ["not signed"], ["signed (DS at %s)" % reg["parent"]])
        state["registry"] = reg
    except DNSError as e:
        notes.append("registry check: %s" % e)
    try:
        info = rdap(z.name)
        old = state.get("rdap") or {}
        if old.get("registrar") and info["registrar"] and old["registrar"] != info["registrar"]:
            change(ALERT, "registrar", [old["registrar"]], [info["registrar"]])
        if old.get("expiry") and info["expiry"] and old["expiry"] != info["expiry"]:
            change(CHANGE, "expiry", [old["expiry"]], [info["expiry"]])
        bad = [s for s in info["status"] if any(b in s.replace(" ", "").lower() for b in BAD_STATUS)]
        if bad:
            warns.append("%s registry status: %s" % (z.name, ", ".join(bad)))
        if info["expiry"]:
            try:
                left = (dt.date.fromisoformat(info["expiry"]) - now.date()).days
                if left < cfg.expiry_warn_days:
                    warns.append("%s expires in %d days (%s)" % (z.name, left, info["expiry"]))
            except ValueError:
                pass
        state["rdap"] = info
    except ZoneboxError as e:
        notes.append("registrar check (RDAP) not available: %s" % e)
    return changes, warns, notes


def served_check(cfg, z, snap, servers, source):
    """Ask every name server for the zone's records: they should agree with each other and with the copy."""
    warns, serials = [], {}
    sets = [k for k in sorted(snap) if k[1] not in {"SOA", "NS"} | VOLATILE_TYPES and k[0] not in z.ignore]
    cuts = {o for (o, t) in snap if t == "NS" and o != z.name}
    sets = [k for k in sets if not any(in_zone(k[0], c) for c in cuts)][:300]
    jobs = [(host, ip, owner, t) for host, ip in servers for owner, t in [(z.name, "SOA")] + sets]
    answers = pmap(lambda j: query(j[1], j[2], j[3], timeout=cfg.timeout).rrs(j[2], j[3]), jobs)
    bad, dead = {}, {}
    for (host, _ip, owner, t), got in zip(jobs, answers):
        if isinstance(got, Exception):
            dead.setdefault(host, str(got))
        elif t == "SOA" and owner == z.name:
            serials[host] = got[0].text.split()[2] if got else "none"
        elif {rr.text for rr in got} != snap[(owner, t)].values:
            vals = ", ".join(sorted(rr.text for rr in got)) or "nothing"
            bad.setdefault(host, []).append("%s %s: %s" % (relative(owner, z.name), t, vals))
    for host, err in sorted(dead.items()):
        warns.append("%s did not answer: %s" % (host, err))
    what = "the API" if source == "api" else "the copy"
    for host, items in sorted(bad.items()):
        warns.append(
            "%s answers differently from %s for %d record%s: %s"
            % (host, what, len(items), "" if len(items) == 1 else "s", "; ".join(items[:5]))
        )
    if len(set(serials.values())) > 1:
        warns.append(
            "%s: name servers have different SOA serials (%s)"
            % (z.name, ", ".join("%s %s" % kv for kv in sorted(serials.items())))
        )
    return warns


# ================================================================================================ tidy
def tcp_open(ip, port, timeout=4.0):
    """True if the port answers, False if not, None if this server cannot reach that kind of address at all."""
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError as e:
        if getattr(e, "errno", None) in (101, 113, 97, 10051, 10065):  # network unreachable / no IPv6 here
            return None
        return False


def spf_lookups(lookup, name, depth=0, seen=None):
    """How many DNS lookups an SPF record needs (the limit is 10)."""
    seen = seen if seen is not None else set()
    if depth > 10 or name in seen:
        return 0
    seen.add(name)
    try:
        recs = [v for v in lookup.values(name, "TXT") if "v=spf1" in v.lower()]
    except DNSError:
        return 0
    if not recs:
        return 0
    spf = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', recs[0]))
    n = 0
    for term in spf.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            n += 1 + spf_lookups(lookup, norm_name(t.split(":", 1)[-1].split("=", 1)[-1]), depth + 1, seen)
        elif t.split(":")[0].split("/")[0] in ("a", "mx", "ptr", "exists"):
            n += 1
    return n


def tidy(cfg, z, snap, lookup):
    """Dead wood in one zone -> [{severity, name, type, problem}]."""
    items, tested = [], {}

    def item(sev, owner, t, problem):
        items.append({"severity": sev, "zone": z.name, "name": owner, "type": t, "problem": problem})

    for (owner, t), rs in sorted(snap.items(), key=sort_key(z.name)):
        if owner in z.ignore:
            continue
        if t in ("A", "AAAA"):
            for ip in sorted(rs.values):
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
                    item("medium", owner, t, "%s is a private or reserved address" % ip)
                    continue
                if ip not in tested:
                    states = [tcp_open(ip, p, cfg.timeout) for p in cfg.tidy_ports]
                    tested[ip] = None if all(x is None for x in states) else [x for x in states if x]
                if tested[ip] == []:
                    item(
                        "medium", owner, t, "%s answers on none of ports %s" % (ip, ", ".join(map(str, cfg.tidy_ports)))
                    )
        elif t == "CNAME":
            target = sorted(rs.values)[0]
            service = any(label.startswith("_") for label in owner.split("."))
            want = "TXT" if "._domainkey." in owner else ("A" if not service else None)
            try:
                found = lookup.values(target, want or "TXT")
                if want == "A" and not found:
                    found = lookup.values(target, "AAAA")
            except DNSError as e:
                if "does not exist" not in str(e):
                    continue  # SERVFAIL or a timeout says nothing about the target
                risky = any(target.endswith(s) or s in target for s in TAKEOVER_SUFFIXES)
                item(
                    "high" if risky else "medium",
                    owner,
                    t,
                    "points at %s, which does not exist%s"
                    % (target, ": someone could claim that name and take over this one" if risky else ""),
                )
                continue
            if want and not found:
                item(
                    "medium",
                    owner,
                    t,
                    "points at %s, which has no %s record" % (target, "DKIM key (TXT)" if want == "TXT" else "address"),
                )
        elif t == "MX":
            for v in sorted(rs.values):
                host = v.split()[-1]
                if host == ".":
                    continue
                if not lookup.ips(host):
                    item("high", owner, t, "mail host %s has no address" % host)
        elif t in ("TXT", "SPF"):
            spf = [v for v in rs.values if "v=spf1" in v.lower()]
            if len(spf) > 1:
                item("high", owner, t, "%d SPF records: receivers treat that as an error" % len(spf))
            if spf:
                n = spf_lookups(lookup, owner)
                if n > 10:
                    item("high", owner, t, "SPF needs %d DNS lookups (the limit is 10): mail may fail SPF" % n)
    mail = (z.name, "MX") in snap or any("v=spf1" in v.lower() for v in snap.get((z.name, "TXT"), RRset(0, [])).values)
    if mail and not any("v=dmarc1" in v.lower() for v in snap.get(("_dmarc." + z.name, "TXT"), RRset(0, [])).values):
        if ("_dmarc." + z.name, "CNAME") not in snap:
            item("low", "_dmarc." + z.name, "TXT", "the domain sends or takes mail but has no DMARC record")
    return items


# ================================================================================================ the run
def dur(s):
    s = int(round(s or 0))
    if s < 60:
        return "%ds" % s
    if s < 3600:
        return "%dm %02ds" % (s // 60, s % 60)
    return "%dh %02dm" % (s // 3600, s % 3600 // 60)


def rotate_log(path, max_bytes, keep):
    try:
        if os.path.getsize(path) < max_bytes:
            return
    except OSError:
        return
    for i in range(keep - 1, 0, -1):
        if os.path.exists("%s.%d" % (path, i)):
            os.replace("%s.%d" % (path, i), "%s.%d" % (path, i + 1))
    if keep:
        os.replace(path, path + ".1")
    else:
        os.remove(path)


def tidy_due(cfg, now, forced):
    if forced:
        return True
    if cfg.tidy_day == "never":
        return False
    return cfg.tidy_day == "daily" or DAYS[now.weekday()] == cfg.tidy_day


class Run:
    def __init__(self, cfg, only=None, email_to=None, no_email=False, force_tidy=False, quiet=False):
        self.cfg, self.only, self.email_to, self.no_email = cfg, only or [], email_to, no_email
        self.force_tidy, self.quiet = force_tidy, quiet
        self.now = dt.datetime.now()
        self.run_id = self.now.strftime("%Y-%m-%d-%H%M")
        self.log_file = os.path.join(cfg.log_dir, "zonebox.log")
        self.status_file = os.path.join(cfg.log_dir, "status.json")
        self.lookup = Lookup(cfg.resolvers, cfg.timeout)

    def log(self, msg):
        line = "%s %s" % (dt.datetime.now().strftime("%F %T"), msg)
        if not self.quiet:
            print(line)
        with open(self.log_file, "a") as f:
            f.write(line + "\n")

    def execute(self):
        os.makedirs(self.cfg.log_dir, exist_ok=True)
        rotate_log(self.log_file, self.cfg.log_max_bytes, self.cfg.log_keep)
        t0 = time.time()
        self.log("===== zonebox %s start (%s, %s)" % (VERSION, self.cfg.label, self.run_id))
        zones = [z for z in self.cfg.zones if z.enabled and (not self.only or z.name in self.only)]
        do_tidy = tidy_due(self.cfg, self.now, self.force_tidy)
        results = [self.do_zone(z, do_tidy) for z in zones]
        st = self.status(results, t0, do_tidy)
        if self.cfg.git:
            err = git_commit(self.cfg, "%s: %s" % (self.run_id, st["subject"]))
            if err:
                st["warnings"].append(err)
        self.write_status(st)
        self.log(
            "===== done: %d zones, %d changes, %d alerts, %d errors (%s)"
            % (st["zones"], st["changes"], st["alerts"], st["errors"], dur(st["duration_s"]))
        )
        self.maybe_email(st)
        return st["alerts"] + st["errors"]

    def read_zone(self, z, state):
        """-> (snapshot, complete, servers, notes, unknown names)."""
        notes, unknown, servers = [], [], []
        try:
            servers = auth_servers(z.name, self.lookup, z.servers or None)
        except DNSError as e:
            if z.source != "api":
                raise
            notes.append("name servers: %s" % e)
        if z.source == "api":
            if not z.token:
                raise ZoneboxError("no %s in %s" % (z.token_var, self.cfg.env_path))
            snap, n = linode_zone(z.name, z.token)
            return snap, True, servers, notes + n, unknown
        if z.source == "axfr":
            last = None
            for host, ip in servers:
                try:
                    rrs = axfr(ip, z.name, z.tsig, timeout=max(self.cfg.timeout * 8, 30))
                    snap = {}
                    for rr in rrs:
                        if rr.cls == CLASS_IN:
                            add(snap, rr.name, rr.tname, rr.ttl, rr.text)
                    return snap, True, servers, notes + ["zone transfer from %s" % host], unknown
                except DNSError as e:
                    last = e
            raise ZoneboxError("zone transfer failed: %s" % last)
        # probe
        names = set(state.get("names", [])) | set(z.names) | {absolutize(n, z.name) for n in COMMON_NAMES}
        trusted = set(state.get("trusted", [])) | set(z.names)
        if z.discover == "crtsh":
            try:
                found = crtsh_names(z.name)
                new = [n for n in found if n not in names]
                names |= set(found)
                if new:
                    notes.append("crt.sh: %d new name%s to look up" % (len(new), "" if len(new) == 1 else "s"))
            except ZoneboxError as e:
                notes.append("crt.sh not available this time: %s" % e)
        last = None
        for host, ip in servers:
            try:
                snap, unknown, wild = probe_zone(z.name, ip, names, trusted, self.cfg.timeout)
                if wild:
                    notes.append("the zone has a wildcard: names only the wildcard answers are left out")
                state["names"] = sorted(names)
                state["trusted"] = sorted(trusted | {o for o, _ in snap})
                return snap, False, servers, notes + ["looked up %d names at %s" % (len(names), host)], unknown
            except DNSError as e:
                last = e
        raise ZoneboxError("no name server answered: %s" % last)

    def do_zone(self, z, do_tidy):
        t0 = time.time()
        res = {
            "zone": z.name, "source": z.describe(), "result": "OK", "records": 0, "complete": True,
            "changes": [], "warnings": [], "notes": [], "tidy": [], "error": "", "secs": 0, "file": "",
        }  # fmt: skip
        state = load_state(self.cfg, z.name)
        prev = load_snapshot(self.cfg, z.name)
        try:
            snap, complete, servers, notes, unknown = self.read_zone(z, state)
        except (ZoneboxError, DNSError, OSError) as e:
            res.update(result="ERROR", error=str(e), secs=time.time() - t0)
            self.log("ERROR %s: %s (last copy kept)" % (z.name, e))
            return res
        res["notes"] += notes
        for name in unknown:  # no answer this time: keep what we had, don't call it removed
            for key in [k for k in (prev or {}) if k[0] == name]:
                snap[key] = prev[key]
        if not complete and prev:  # looked-up TTLs wander: keep the saved TTL while the values are the same
            for key, rs in snap.items():
                if key in prev and prev[key].values == rs.values:
                    rs.ttl = prev[key].ttl
        if unknown:
            res["warnings"].append(
                "%s: no answer for %d name%s (%s); last copy kept for those"
                % (
                    z.name,
                    len(unknown),
                    "" if len(unknown) == 1 else "s",
                    ", ".join(relative(n, z.name) for n in unknown[:5]),
                )
            )
        if not snap:
            res.update(result="ERROR", error="no records found", secs=time.time() - t0)
            self.log("ERROR %s: no records found (last copy kept)" % z.name)
            return res
        res["complete"] = complete
        res["records"] = count_records(snap)
        if prev is None:
            res["result"] = "FIRST"
            if state.get("seeded"):
                res["notes"].append("first copy; compared with nothing yet")
        else:
            res["changes"] = diff(self.cfg, z, prev, snap, ttls=complete)
        hc, hw, hn = hijack_checks(self.cfg, z, state, self.lookup, self.now)
        res["changes"] += hc
        res["warnings"] += hw
        res["notes"] += hn
        if state.get("registry", {}).get("ns") and servers and not z.servers:
            zone_ns = sorted({h.rstrip(".") + "." for h, _ in servers})
            if zone_ns != sorted(state["registry"]["ns"]):
                res["warnings"].append(
                    "%s: the registry lists name servers %s, the zone itself %s"
                    % (z.name, ", ".join(state["registry"]["ns"]), ", ".join(zone_ns))
                )
        if servers:
            res["warnings"] += served_check(self.cfg, z, snap, servers if complete else servers[1:], z.source)
        if do_tidy:
            res["tidy"] = tidy(self.cfg, z, snap, self.lookup)
        levels = {c["level"] for c in res["changes"]}
        if ALERT in levels:
            res["result"] = ALERT
        elif res["changes"] and res["result"] != "FIRST":
            res["result"] = "CHANGES"
        elif res["changes"]:
            res["result"] = "FIRST"
        # save
        header = [
            "Zonebox copy of %s, %s" % (z.name, self.now.strftime("%F %H:%M")),
            "Source: %s. %d records." % (z.describe(), res["records"]),
        ]
        if not complete:
            header.append("PARTIAL: only the names Zonebox knows about (looked up one by one), not the whole zone.")
            header.append("TTLs are as the name servers answered the first time; they may be lower than the set TTL.")
        header.append("Import into any DNS host, or compare two copies with diff.")
        changed = prev is None or prev != snap
        res["file"] = self.cfg.zone_file(z.name)
        if changed:
            text = zone_text(z.name, snap, header)
            write_atomic(res["file"], text)
            if not self.cfg.git:
                write_atomic(
                    os.path.join(self.cfg.data_dir, "history", z.name.rstrip("."), self.run_id + ".zone"), text
                )
        state.pop("seeded", None)
        write_atomic(self.cfg.state_file(z.name), json.dumps(state, indent=1, sort_keys=True))
        res["secs"] = time.time() - t0
        counts = ", ".join(
            "%d %s" % (sum(1 for c in res["changes"] if c["level"] == lv), lv)
            for lv in (ALERT, CHANGE, NEW)
            if any(c["level"] == lv for c in res["changes"])
        )
        self.log(
            "%-6s %s: %d records, %s%s"
            % (res["result"][:6], z.name, res["records"], counts or "no changes", " (%s)" % dur(res["secs"]))
        )
        return res

    def status(self, results, t0, did_tidy):
        changes = [c for r in results for c in r["changes"]]
        alerts = sum(1 for c in changes if c["level"] == ALERT)
        errors = sum(1 for r in results if r["result"] == "ERROR")
        warnings = list(self.cfg.warnings) + [w for r in results for w in r["warnings"]]
        return {
            "zonebox": VERSION,
            "label": self.cfg.label,
            "host": socket.getfqdn(),
            "run": self.run_id,
            "started": dt.datetime.fromtimestamp(t0).strftime("%F %T"),
            "finished": dt.datetime.now().strftime("%F %T"),
            "duration_s": round(time.time() - t0, 1),
            "zones": len(results),
            "records": sum(r["records"] for r in results),
            "changes": len(changes),
            "alerts": alerts,
            "errors": errors,
            "warnings": warnings,
            "tidy": did_tidy,
            "only": self.only,
            "subject": subject(self.cfg.label, len(results), len(changes), alerts + errors),
            "results": results,
            "log": self.log_file,
            "data_dir": self.cfg.data_dir,
        }

    def write_status(self, st):
        write_atomic(self.status_file, json.dumps(st, indent=1))

    def maybe_email(self, st):
        mode = self.cfg.email_mode
        if self.no_email or mode == "never":
            return
        if mode == "on_change" and not (st["changes"] or st["errors"] or st["warnings"]):
            self.log("     email skipped (email=on_change, nothing changed)")
            return
        err = send_email(self.cfg, st, self.email_to)
        self.log("FAIL email: %s" % err if err else "OK   email to %s" % (self.email_to or self.cfg.email["to"]))


def subject(label, zones, changes, alerts):
    return "Zonebox for %s, Zones: %d, Changes: %d, Alerts: %d" % (label, zones, changes, alerts)


def send_email(cfg, st, to=None):
    """Send the report; returns None, or what went wrong."""
    e = cfg.email
    to = to or e["to"]
    if not (e["server"] and to and e["from"]):
        return "not configured (SMTP_HOST, EMAIL_TO and EMAIL_FROM in %s)" % cfg.env_path
    text = report_text(st)
    try:
        page = report_html(st)
    except Exception as ex:  # never lose the report because of the HTML
        page = None
        text += "\n(The HTML report failed: %s. This is the plain-text version.)\n" % ex
    msg = EmailMessage()
    msg["From"] = formataddr((e["from_name"], e["from"]))
    msg["To"] = to
    msg["Subject"] = st["subject"]
    msg["Date"] = formatdate(localtime=True)
    msg.set_content(text)
    if page:
        msg.add_alternative(page, subtype="html")
    try:
        cls = smtplib.SMTP_SSL if e["secure"] == "ssl" else smtplib.SMTP
        with cls(e["server"], e["port"], timeout=60) as s:
            if e["secure"] == "tls":
                s.starttls()
            if e["auth"]:
                s.login(e["username"], e["password"])
            s.send_message(msg)
    except (OSError, smtplib.SMTPException) as ex:
        return "%s: %s" % (type(ex).__name__, str(ex)[:200])
    return None


# ================================================================================================ reports
def change_line(c):
    rel = relative(c["name"], c["zone"])
    if c["kind"] == "ttl":
        return "%s %s TTL %s -> %s" % (rel, c["type"], c["ttl_before"], c["ttl_after"])
    before = ", ".join(c["before"]) or "-"
    after = ", ".join(c["after"]) or "-"
    if c["kind"] == "added":
        return "%s %s added: %s" % (rel, c["type"], after)
    if c["kind"] == "removed":
        return "%s %s removed (was %s)" % (rel, c["type"], before)
    same = c.get("same")
    return "%s %s: %s -> %s%s" % (rel, c["type"], before, after, " (%d unchanged)" % same if same else "")


def report_text(st):
    out = [
        st["subject"],
        "",
        "Host:     %s" % st["host"],
        "Run:      %s" % st["run"],
        "Finished: %s (%s)" % (st["finished"], dur(st["duration_s"])),
        "",
    ]
    if st["warnings"]:
        out += ["Warnings:"] + ["  " + w for w in st["warnings"]] + [""]
    out.append("Zones:")
    for r in st["results"]:
        detail = r["error"] or "%d records%s" % (r["records"], "" if r["complete"] else " (partial)")
        out.append("  %-8s %-30s %-18s %s" % (r["result"], r["zone"], r["source"], detail))
    for r in st["results"]:
        if r["changes"]:
            out += ["", "%s:" % r["zone"]] + ["  %-7s %s" % (c["level"], change_line(c)) for c in r["changes"]]
    tidy_items = [i for r in st["results"] for i in r["tidy"]]
    if st["tidy"]:
        out += ["", "Tidy report:"]
        out += ["  %-6s %s %s: %s" % (i["severity"], i["name"], i["type"], i["problem"]) for i in tidy_items] or [
            "  nothing to tidy"
        ]
    notes = [(r["zone"], n) for r in st["results"] for n in r["notes"]]
    if notes:
        out += ["", "Notes:"] + ["  %s: %s" % zn for zn in notes]
    out += ["", "Copies: %s" % st["data_dir"], "Log:    %s" % st["log"]]
    return "\n".join(out) + "\n"


# Colours and fonts shared with Shoebox and Tickbox (same family). Inline styles and tables only.
BG, SURFACE, INK, MUTED, LINE = "#f5f7f9", "#ffffff", "#16202a", "#566272", "#dce2e8"
ACCENT, ACCENT_SOFT, KRAFT = "#2f6f5e", "#e3efea", "#b58a5a"
RED, RED_SOFT, AMBER, AMBER_SOFT, GREY, GREY_SOFT = "#b42318", "#fdecea", "#8a5a00", "#fdf3d7", "#566272", "#eef1f4"
BLUE, BLUE_SOFT = "#1d4f91", "#e6eef9"
SANS = "Inter,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"
DISPLAY = "'Space Grotesk',-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
TD = 'style="padding:9px 8px;border-bottom:1px solid %s;vertical-align:top;overflow-wrap:anywhere"' % LINE
TH = (
    'style="padding:0 8px 8px;border-bottom:1px solid %s;text-align:left;font-size:12px;font-weight:600;color:%s;'
    'text-transform:uppercase;letter-spacing:.06em;white-space:nowrap"' % (LINE, MUTED)
)
TDR = (
    'style="padding:9px 8px;border-bottom:1px solid %s;vertical-align:top;text-align:right;white-space:nowrap;'
    'color:%s"' % (LINE, MUTED)
)
esc = html.escape
PILLS = {
    "OK": (ACCENT, ACCENT_SOFT, "NO CHANGE"),
    "FIRST": (ACCENT, ACCENT_SOFT, "FIRST COPY"),
    "CHANGES": (AMBER, AMBER_SOFT, "CHANGED"),
    ALERT: (RED, RED_SOFT, "ALERT"),
    ERROR: (RED, RED_SOFT, "ERROR"),
    CHANGE: (AMBER, AMBER_SOFT, "CHANGE"),
    NEW: (BLUE, BLUE_SOFT, "NEW"),
    "high": (RED, RED_SOFT, "HIGH"),
    "medium": (AMBER, AMBER_SOFT, "MEDIUM"),
    "low": (GREY, GREY_SOFT, "LOW"),
}


def _code(text, colour=INK, size=14):
    """Monospace; the empty spans around dots stop mail clients turning names into links."""
    return '<span style="font-family:%s;font-size:%dpx;color:%s">%s</span>' % (
        MONO,
        size,
        colour,
        esc(str(text)).replace(".", "<span>.</span>"),
    )


def _pill(key):
    colour, soft, text = PILLS.get(key, PILLS[ERROR])
    return (
        '<span style="display:inline-block;padding:2px 9px;border-radius:999px;white-space:nowrap;'
        'background:%s;color:%s;font-size:12px;font-weight:600;letter-spacing:.03em">%s</span>' % (soft, colour, text)
    )


def _section(title, body, note=""):
    return '<h2 style="margin:30px 0 4px;font-family:%s;font-size:19px;font-weight:700;color:%s">%s</h2>%s%s' % (
        DISPLAY,
        INK,
        esc(title),
        '<p style="margin:0 0 12px;color:%s;font-size:14px;line-height:1.5">%s</p>' % (MUTED, note)
        if note
        else '<div style="height:8px"></div>',
        body,
    )


def _table(head, rows, right=()):
    h = "".join(
        "<th %s>%s</th>" % (TH.replace("text-align:left", "text-align:right") if n in right else TH, esc(x))
        for n, x in enumerate(head)
    )
    b = "".join(
        "<tr>%s</tr>" % "".join("<td %s>%s</td>" % (TDR if n in right else TD, c) for n, c in enumerate(r))
        for r in rows
    )
    return (
        '<table role="presentation" cellspacing="0" cellpadding="0" '
        'style="border-collapse:collapse;width:100%%;font-size:14px">'
        "<tr>%s</tr>%s</table>" % (h, b)
    )


def _tile(label, value, sub=""):
    return (
        '<td style="padding:12px 14px;background:%s;border:1px solid %s;border-radius:10px;width:25%%;'
        'vertical-align:top">'
        '<div style="font-size:12px;font-weight:600;color:%s;text-transform:uppercase;letter-spacing:.06em">%s</div>'
        '<div style="font-family:%s;font-size:22px;font-weight:700;color:%s;margin-top:4px">%s</div>'
        '<div style="font-size:13px;color:%s;margin-top:2px">%s</div></td>'
        % (BG, LINE, MUTED, esc(label), DISPLAY, INK, esc(value), MUTED, esc(sub))
    )


def _logo():
    """The Zonebox mark: a green box with three white zone-file lines, from table cells so every client shows it."""
    bar = '<div style="height:3px;background:#ffffff;border-radius:2px;margin:%s"></div>'
    return (
        '<div style="width:28px;height:28px;border-radius:6px;background:%s;border-bottom:3px solid %s;'
        'box-sizing:border-box;padding:7px 6px 0">%s%s%s</div>'
        % (ACCENT, KRAFT, bar % "0 0 4px", bar % "0 6px 4px 0", bar % "0 3px 0 0")
    )


def _values(vals, colour):
    if not vals:
        return '<span style="color:%s">&ndash;</span>' % MUTED
    return "<br>".join(_code(v[:300], colour, 12) for v in vals[:8]) + (
        '<br><span style="font-size:12px;color:%s">+%d more</span>' % (MUTED, len(vals) - 8) if len(vals) > 8 else ""
    )


def report_html(st):
    alerts, errors, changes = st["alerts"], st["errors"], st["changes"]
    if alerts or errors:
        colour, soft, mark = RED, RED_SOFT, "!"
        bits = []
        if alerts:
            bits.append("%d alert%s" % (alerts, "" if alerts == 1 else "s"))
        if errors:
            bits.append("%d zone%s not read" % (errors, "" if errors == 1 else "s"))
        title = ", ".join(bits)
    elif changes:
        colour, soft, mark = AMBER, AMBER_SOFT, "&#8645;"
        title = "%d change%s" % (changes, "" if changes == 1 else "s")
    else:
        colour, soft, mark, title = ACCENT, ACCENT_SOFT, "&#10003;", "No changes"
    p = [
        '<div style="font-family:%s;max-width:760px;margin:0 auto;color:%s;font-size:15px;line-height:1.45">'
        % (SANS, INK),
        '<table role="presentation" cellspacing="0" cellpadding="0" style="width:100%%;border-collapse:collapse;'
        'margin:4px 0 14px"><tr>'
        '<td style="width:38px;vertical-align:middle">%s</td>'
        '<td style="vertical-align:middle;font-family:%s;font-size:20px;font-weight:700;color:%s">Zonebox</td>'
        '<td style="vertical-align:middle;text-align:right;font-size:13px;color:%s">%s</td></tr></table>'
        % (_logo(), DISPLAY, INK, MUTED, _code(st["label"], MUTED, 13)),
        '<div style="background:%s;border:1px solid %s;border-radius:14px;overflow:hidden">' % (SURFACE, LINE),
        '<div style="height:5px;background:%s"></div>' % colour,
        '<div style="padding:22px 22px 8px">',
        '<table role="presentation" cellspacing="0" cellpadding="0" style="border-collapse:collapse"><tr>'
        '<td style="vertical-align:middle;padding-right:12px"><div style="width:40px;height:40px;border-radius:999px;'
        'background:%s;color:%s;font-size:22px;font-weight:700;line-height:40px;text-align:center">%s</div></td>'
        '<td style="vertical-align:middle"><div style="font-family:%s;font-size:28px;font-weight:700;color:%s;'
        'line-height:1.1">%s</div><div style="font-size:14px;color:%s;margin-top:3px">Run %s &middot; finished %s'
        "</div></td></tr></table>"
        % (soft, colour, mark, DISPLAY, INK, esc(title), MUTED, esc(st["run"]), esc(st["finished"][11:16])),
    ]
    if st["warnings"]:
        p.append(
            '<div style="background:%s;border-left:4px solid %s;border-radius:8px;padding:12px 14px;margin-top:18px;'
            'color:%s;font-size:14px"><b>Worth a look</b><br>%s</div>'
            % (AMBER_SOFT, AMBER, AMBER, "<br>".join(esc(w) for w in st["warnings"]))
        )
    p.append(
        '<table role="presentation" cellspacing="6" cellpadding="0" '
        'style="width:100%%;border-collapse:separate;margin:16px -6px 0"><tr>%s%s</tr><tr>%s%s</tr></table>'
        % (
            _tile("Zones", str(st["zones"]), "%d records" % st["records"]),
            _tile("Changes", str(changes), "since the last copy"),
            _tile("Alerts", str(alerts), "working records or registry"),
            _tile("Errors", str(errors), "zones not read" if errors else "every zone read"),
        )
    )
    rows = []
    for r in st["results"]:
        cell = _code(r["zone"].rstrip("."), INK, 14) + '<br><span style="font-size:12px;color:%s">%s</span>' % (
            MUTED,
            esc(r["source"] + ("" if r["complete"] else ", partial")),
        )
        if r["error"]:
            cell += '<br><span style="font-size:12px;color:%s">%s</span>' % (RED, esc(r["error"]))
        n = len(r["changes"])
        rows.append([cell, _pill(r["result"]), "%d" % r["records"], "%d" % n if n else ""])
    p.append(_section("Zones", _table(["Zone", "", "Records", "Changes"], rows, right=(2, 3))))
    for r in st["results"]:
        if not r["changes"]:
            continue
        crow = []
        for c in r["changes"]:
            name = _code(relative(c["name"], c["zone"]), INK, 13) + " " + _code(c["type"], MUTED, 12)
            if c["kind"] == "ttl":
                what = '<span style="font-size:13px">TTL %s &rarr; %s</span>' % (c["ttl_before"], c["ttl_after"])
                crow.append([_pill(c["level"]), name, what, ""])
            else:
                after = _values(c["after"], INK)
                if c.get("same"):
                    after += '<br><span style="font-size:12px;color:%s">%d other value%s unchanged</span>' % (
                        MUTED,
                        c["same"],
                        "" if c["same"] == 1 else "s",
                    )
                crow.append([_pill(c["level"]), name, _values(c["before"], MUTED), after])
        p.append(
            _section(
                r["zone"].rstrip("."),
                _table(["", "Record", "Before", "Now"], crow),
                "ALERT: a working record or the registry changed. CHANGE: other edits. NEW: a name that wasn't there.",
            )
        )
    if st["tidy"]:
        items = [i for r in st["results"] for i in r["tidy"]]
        if items:
            trows = [
                [_pill(i["severity"]), _code(i["name"].rstrip("."), INK, 13) + " " + _code(i["type"], MUTED, 12),
                 esc(i["problem"])]
                for i in items
            ]  # fmt: skip
            body = _table(["", "Record", "Problem"], trows)
        else:
            body = '<p style="margin:0;color:%s">Nothing to tidy.</p>' % MUTED
        p.append(_section("Tidy report", body, "Weekly: records that point at nothing, and mail settings to check."))
    notes = [(r["zone"], n) for r in st["results"] for n in r["notes"]]
    if notes:
        p.append(
            _section(
                "Notes",
                '<p style="margin:0;font-size:13px;color:%s;line-height:1.6">%s</p>'
                % (MUTED, "<br>".join("%s: %s" % (_code(z.rstrip("."), MUTED, 12), esc(n)) for z, n in notes)),
            )
        )
    p.append(
        '<div style="height:22px"></div></div></div>'
        '<p style="margin:16px 4px 0;font-size:12px;color:%s;line-height:1.6">'
        '<span style="color:%s">&#9632;</span> Sent by Zonebox %s on %s &middot; copies in %s</p></div>'
        % (MUTED, KRAFT, esc(st["zonebox"]), esc(st["host"]), _code(st["data_dir"], MUTED, 12))
    )
    return (
        '<!doctype html><html><head><meta name="color-scheme" content="light"><meta name="supported-color-schemes" '
        'content="light"></head><body style="margin:0;padding:16px 10px;background:%s">%s</body></html>'
        % (BG, "".join(p))
    )


def sample_status(cfg):
    """A made-up run for test-email: one of each kind of result."""
    now = dt.datetime.now()
    z1, z2, z3 = "example.com.", "example.org.", "example.net."

    def ch(level, zone, name, t, kind, before, after):
        return {"level": level, "zone": zone, "name": name + "." + zone if name != "@" else zone, "type": t,
                "kind": kind, "before": before, "after": after, "ttl_before": 300, "ttl_after": 300}  # fmt: skip

    results = [
        {"zone": z1, "source": "api (linode)", "result": ALERT, "records": 24, "complete": True, "error": "",
         "changes": [ch(ALERT, z1, "@", "MX", "changed", ["10 mail.example.com."], ["10 mx.attacker.example."]),
                     ch(CHANGE, z1, "test", "A", "removed", ["192.0.2.10"], []),
                     ch(NEW, z1, "crm", "CNAME", "added", [], ["example.crmhost.example."])],
         "warnings": [], "notes": [], "secs": 3,
         "tidy": [{"severity": "high", "zone": z1, "name": "old." + z1, "type": "CNAME",
                   "problem": "points at example-old.azurewebsites.net., which does not exist: someone could "
                              "claim that name and take over this one"}]},
        {"zone": z2, "source": "axfr + TSIG", "result": "OK", "records": 57, "complete": True, "error": "",
         "changes": [], "warnings": [], "notes": [], "tidy": [], "secs": 1},
        {"zone": z3, "source": "probe + crt.sh", "result": "ERROR", "records": 0, "complete": False,
         "error": "no name server answered: ns1.example.net: no answer in 4s", "changes": [], "warnings": [],
         "notes": ["crt.sh: 2 new names to look up"], "tidy": [], "secs": 12},
    ]  # fmt: skip
    return {
        "zonebox": VERSION, "label": cfg.label, "host": socket.getfqdn(), "run": now.strftime("%Y-%m-%d-%H%M"),
        "started": now.strftime("%F %T"), "finished": now.strftime("%F %T"), "duration_s": 16, "zones": 3,
        "records": 81, "changes": 3, "alerts": 1, "errors": 1, "tidy": True, "only": [],
        "warnings": ["example.org expires in 21 days (2027-01-05)"],
        "subject": "[test] " + subject(cfg.label, 3, 3, 2), "results": results,
        "log": os.path.join(cfg.log_dir, "zonebox.log"), "data_dir": cfg.data_dir,
    }  # fmt: skip


# ================================================================================================ commands
def cmd_check(cfg):
    """Validate the config and try each source. Changes nothing. Returns the number of problems."""
    problems = 0
    print("Config:   %s (%d zones, label %s)" % (cfg.path, len(cfg.zones), cfg.label))
    for w in cfg.warnings:
        print("WARNING   %s" % w)
    lookup = Lookup(cfg.resolvers, cfg.timeout)
    try:
        lookup.ns_of("com.")
        print("Resolver: %s" % ", ".join(cfg.resolvers))
    except DNSError as e:
        print("PROBLEM   resolver %s: %s" % (", ".join(cfg.resolvers), e))
        problems += 1
    for z in cfg.zones:
        print("%-30s %s%s" % (z.name, z.describe(), "" if z.enabled else "  (DISABLED)"))
        try:
            servers = auth_servers(z.name, lookup, z.servers or None)
            print("    name servers: %s" % ", ".join("%s (%s)" % hi if hi[0] != hi[1] else hi[0] for hi in servers))
        except DNSError as e:
            servers = []
            print("    PROBLEM: %s" % e)
            problems += 1
        try:
            if z.source == "api":
                if not z.token:
                    raise ZoneboxError("no %s in %s" % (z.token_var, cfg.env_path))
                snap, notes = linode_zone(z.name, z.token)
                print(
                    "    OK: the Linode API returns %d records%s"
                    % (count_records(snap), "; " + "; ".join(notes) if notes else "")
                )
            elif z.source == "axfr":
                if z.tsig_var and not z.tsig:
                    raise ZoneboxError("no %s in %s" % (z.tsig_var, cfg.env_path))
                rrs = axfr(servers[0][1], z.name, z.tsig) if servers else []
                print("    OK: zone transfer from %s, %d records" % (servers[0][0], len(rrs)))
            else:
                n = len(load_state(cfg, z.name).get("names", []))
                print("    OK: %d names known from earlier runs and seeds (plus the common names)" % n)
        except (ZoneboxError, DNSError, IndexError) as e:
            print("    PROBLEM: %s" % e)
            problems += 1
    for tag, d in (("data_dir", cfg.data_dir), ("log_dir", cfg.log_dir)):
        p = d
        while not os.path.exists(p):
            p = os.path.dirname(p)
        if not os.access(p, os.W_OK):
            print("PROBLEM   %s %s cannot be written" % (tag, d))
            problems += 1
    print("Copies:   %s%s" % (cfg.data_dir, " (git)" if cfg.git else ""))
    if cfg.git and not shutil.which("git"):
        print("PROBLEM   <git>yes</git> but git is not installed")
        problems += 1
    if cfg.email_mode == "never":
        print("Email:    off (<email>never</email>)")
    elif cfg.email_ready():
        print(
            "Email:    %s, to %s via %s:%d" % (cfg.email_mode, cfg.email["to"], cfg.email["server"], cfg.email["port"])
        )
    else:
        print(
            "PROBLEM   email is %s but not configured: SMTP_HOST, EMAIL_TO, EMAIL_FROM in %s"
            % (cfg.email_mode, cfg.env_path)
        )
        problems += 1
    print("%d problem%s" % (problems, "" if problems == 1 else "s"))
    return problems


def find_zone(cfg, name):
    zone = norm_name(name)
    for z in cfg.zones:
        if z.name == zone:
            return z
    raise ZoneboxError("%s is not in %s" % (zone, cfg.path))


def cmd_seed(cfg, name, path):
    """Set a zone's baseline from a zone file (or a list of names) you already have."""
    z = find_zone(cfg, name)
    with open(path) as f:
        text = f.read()
    names = read_names_list(text, z.name)
    state = load_state(cfg, z.name)
    if names is not None:
        state["names"] = sorted(set(state.get("names", [])) | set(names))
        state["trusted"] = sorted(set(state.get("trusted", [])) | set(names))
        write_atomic(cfg.state_file(z.name), json.dumps(state, indent=1, sort_keys=True))
        print(
            "%s: %d names added to the look-up list (no records: the first run makes the baseline)"
            % (z.name, len(names))
        )
        return 0
    snap = parse_zone_file(text, z.name)
    outside = [o for o, _ in snap if not in_zone(o, z.name)]
    if outside:
        raise ZoneboxError("the file has names outside %s, e.g. %s" % (z.name, outside[0]))
    when = dt.datetime.now().strftime("%F %H:%M")
    header = [
        "Zonebox seed for %s from %s, %s" % (z.name, os.path.basename(path), when),
        "%d records. The next run compares the live zone with this." % count_records(snap),
    ]
    write_atomic(cfg.zone_file(z.name), zone_text(z.name, snap, header))
    owners = sorted({o for o, _ in snap})
    state["names"] = sorted(set(state.get("names", [])) | set(owners))
    state["trusted"] = sorted(set(state.get("trusted", [])) | set(owners))
    state["seeded"] = dt.datetime.now().strftime("%F %T")
    write_atomic(cfg.state_file(z.name), json.dumps(state, indent=1, sort_keys=True))
    if cfg.git:
        err = git_commit(cfg, "seed %s from %s" % (z.name, os.path.basename(path)))
        if err:
            print("zonebox: %s" % err, file=sys.stderr)
    print(
        "%s: baseline set, %d records on %d names. The next run reports any difference."
        % (z.name, count_records(snap), len(owners))
    )
    return 0


def cmd_discover(cfg, name):
    z = find_zone(cfg, name)
    found = crtsh_names(z.name)
    known = set(load_state(cfg, z.name).get("names", []))
    for n in found:
        print("%s %s" % ("  " if n in known else "+ ", n))
    print(
        "%d names in certificate logs, %d not looked up yet (+)" % (len(found), sum(1 for n in found if n not in known))
    )
    return 0


def cmd_show(cfg, name):
    z = find_zone(cfg, name)
    p = cfg.zone_file(z.name)
    if not os.path.exists(p):
        raise ZoneboxError("no copy of %s yet (run zonebox first)" % z.name)
    with open(p) as f:
        sys.stdout.write(f.read())
    return 0


def cmd_test_email(cfg, to=None):
    err = send_email(cfg, sample_status(cfg), to)
    if err:
        print("zonebox: email failed: %s" % err, file=sys.stderr)
        return 1
    print("sample report sent to %s" % (to or cfg.email["to"]))
    return 0


class Lock:
    """One run at a time per label (flock on Linux and macOS; on Windows, an exclusive create)."""

    def __init__(self, label):
        d = "/run/lock" if os.access("/run/lock", os.W_OK) else tempfile.gettempdir()
        self.path = os.path.join(d, "zonebox-%s.lock" % label)
        self.f = None

    def __enter__(self):
        if fcntl:
            self.f = open(self.path, "w")
            try:
                fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                self.f.close()
                return False
            return True
        try:
            self.f = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            return True
        except FileExistsError:
            return False

    def __exit__(self, *exc):
        if fcntl and self.f:
            self.f.close()
        elif self.f is not None:
            os.close(self.f)
            os.remove(self.path)


ETC_CONFIG = "/etc/zonebox/zones.xml"


def default_config():
    if os.environ.get("ZONEBOX_CONFIG"):
        return os.environ["ZONEBOX_CONFIG"]
    here = os.path.join(HERE, "zones.xml")
    return here if os.path.exists(here) else ETC_CONFIG


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zonebox.py", description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "-c",
        "--config",
        default=default_config(),
        help="zones.xml (default: $ZONEBOX_CONFIG, else zones.xml next to zonebox.py, else %s)" % ETC_CONFIG,
    )
    ap.add_argument("--env", help="secrets file (default: <env_file>, else .env next to the config)")
    ap.add_argument("--version", action="version", version="zonebox " + VERSION)
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="read every zone, compare, save, send the email")
    r.add_argument("--only", metavar="ZONES", help="only these zones, comma separated")
    r.add_argument("--tidy", action="store_true", help="include the tidy report today")
    r.add_argument("--no-email", action="store_true", help="do not send the email this time")
    r.add_argument("--email-to", metavar="ADDR", help="send this run's email here instead of EMAIL_TO")
    r.add_argument("-q", "--quiet", action="store_true", help="no progress lines (the log still has them)")
    sub.add_parser("check", help="validate the config and test each source; changes nothing")
    s = sub.add_parser("seed", help="set a zone's baseline from a zone file or a list of names")
    s.add_argument("zone")
    s.add_argument("-f", "--file", required=True, help="a zone file (BIND format) or a list of names, one per line")
    d = sub.add_parser("discover", help="names in certificate logs for a zone (adds none)")
    d.add_argument("zone")
    sh = sub.add_parser("show", help="print the last copy of a zone")
    sh.add_argument("zone")
    t = sub.add_parser("test-email", help="send a sample report to check the email settings")
    t.add_argument("--email-to", metavar="ADDR")
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 64
    try:
        cfg = Config(args.config, args.env)
        if args.cmd == "check":
            return min(cmd_check(cfg), 100)
        if args.cmd == "show":
            return cmd_show(cfg, args.zone)
        if args.cmd == "discover":
            return cmd_discover(cfg, args.zone)
        if args.cmd == "test-email":
            return cmd_test_email(cfg, args.email_to)
        old = os.umask(0o077)  # the copies list every host name: root-only
        try:
            if args.cmd == "seed":
                return cmd_seed(cfg, args.zone, args.file)
            only = [norm_name(x) for x in (args.only or "").split(",") if x.strip()]
            unknown = [x for x in only if x not in {z.name for z in cfg.zones}]
            if unknown:
                raise ZoneboxError("--only: %s is not in the config" % ", ".join(unknown))
            os.makedirs(cfg.log_dir, exist_ok=True)
            with Lock(cfg.label) as got:
                if not got:
                    print("zonebox: another run for %s is still going, not starting" % cfg.label, file=sys.stderr)
                    return 1
                return min(Run(cfg, only, args.email_to, args.no_email, args.tidy, args.quiet).execute(), 100)
        finally:
            os.umask(old)
    except ZoneboxError as e:
        print("zonebox: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
