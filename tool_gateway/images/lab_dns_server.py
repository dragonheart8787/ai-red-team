"""The lab's DNS server: answers a fixed table of records, and nothing else (recon batch 1).

What it is for: dns.resolve (dnsx) needs a nameserver to ask, and the only one a test may let it
reach is one inside the lab's internal network. This is that server. It is the stdlib only, staged
into a scratch image by build_lab_dns_image.sh (_python_scratch.sh, started with -I -S).

What it does, and every way it says no:

* a query for a (name, type) in ``RECORDS`` gets that answer, authoritative (AA=1);
* a query for a name whose only record is a CNAME, for another type, gets the CNAME and, when the
  CNAME's target is in the table with that type, the target's records too;
* every other query -- an unknown name, a known name with a type it has no record of, AXFR/IXFR/
  ANY, a message with other than exactly one question, an opcode other than QUERY, a response
  sent to it -- gets REFUSED (rcode 5), or nothing when the message cannot even be parsed;
* it never recurses (RA is always 0, whatever RD says), never forwards, never opens a connection
  of its own, and listens on UDP only (a zone transfer needs TCP, which is not there).

Every answer is logged to stdout as one line: the question and the rcode. That log is the witness
a test reads: a query that never reached this server has no line here.
"""

from __future__ import annotations

import socket
import struct
import sys

PORT = 53

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_NAMES = {TYPE_A: "A", TYPE_NS: "NS", TYPE_CNAME: "CNAME", TYPE_SOA: "SOA", TYPE_PTR: "PTR",
              TYPE_MX: "MX", TYPE_TXT: "TXT", TYPE_AAAA: "AAAA"}
CLASS_IN = 1
RCODE_NOERROR = 0
RCODE_REFUSED = 5
TTL = 300

ZONE = "lab.cyberorch.test"

#: The whole table: (owner name, type) -> the record data, in presentation form. ``.test`` is
#: reserved (RFC 2606), so no name here exists anywhere outside the lab. ``alias`` points at a
#: name outside the zone, which is in the table only as that CNAME's target.
RECORDS: dict[tuple[str, int], tuple[str, ...]] = {
    (f"www.{ZONE}", TYPE_A): ("10.96.75.80",),
    (f"www.{ZONE}", TYPE_AAAA): ("fd00:96:75::80",),
    (f"alias.{ZONE}", TYPE_CNAME): (f"www.{ZONE}",),
    (f"outside.{ZONE}", TYPE_CNAME): ("admin.elsewhere.cyberorch.test",),
    (ZONE, TYPE_MX): (f"10 mail.{ZONE}",),
    (ZONE, TYPE_NS): (f"ns.{ZONE}",),
    (ZONE, TYPE_TXT): ("v=lab1 recon batch 1",),
    (ZONE, TYPE_SOA): (f"ns.{ZONE} hostmaster.{ZONE} 1 3600 600 86400 300",),
    ("80.75.96.10.in-addr.arpa", TYPE_PTR): (f"www.{ZONE}",),
}


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _read_name(msg: bytes, offset: int) -> tuple[str, int]:
    """A question name, uncompressed (a query has nothing earlier to point at)."""
    labels: list[str] = []
    while True:
        length = msg[offset]
        if length & 0xC0:
            raise ValueError("compressed name in a question")
        offset += 1
        if length == 0:
            return ".".join(labels).lower(), offset
        labels.append(msg[offset:offset + length].decode("ascii"))
        offset += length
        if offset > len(msg):
            raise ValueError("name runs past the message")


def _rdata(rtype: int, value: str) -> bytes:
    if rtype == TYPE_A:
        return socket.inet_pton(socket.AF_INET, value)
    if rtype == TYPE_AAAA:
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
        return _encode_name(value)
    if rtype == TYPE_MX:
        pref, host = value.split()
        return struct.pack("!H", int(pref)) + _encode_name(host)
    if rtype == TYPE_TXT:
        raw = value.encode("ascii")
        return bytes([len(raw)]) + raw
    if rtype == TYPE_SOA:
        mname, rname, *nums = value.split()
        return _encode_name(mname) + _encode_name(rname) + struct.pack("!5I", *map(int, nums))
    raise ValueError(rtype)


def _rr(name: str, rtype: int, value: str) -> bytes:
    data = _rdata(rtype, value)
    return _encode_name(name) + struct.pack("!HHIH", rtype, CLASS_IN, TTL, len(data)) + data


def answers(qname: str, qtype: int) -> list[bytes] | None:
    """The answer records for a question, or None: the question is refused."""
    if qtype not in TYPE_NAMES:
        return None
    direct = RECORDS.get((qname, qtype))
    if direct is not None:
        return [_rr(qname, qtype, value) for value in direct]
    cname = RECORDS.get((qname, TYPE_CNAME))
    if cname is None:
        return None
    out = [_rr(qname, TYPE_CNAME, cname[0])]
    for value in RECORDS.get((cname[0], qtype), ()):
        out.append(_rr(cname[0], qtype, value))
    return out


def respond(msg: bytes) -> tuple[bytes | None, str]:
    """The reply to one datagram, and its log line. None: nothing is sent."""
    if len(msg) < 12:
        return None, "drop short"
    qid, flags, qdcount, _an, _ns, _ar = struct.unpack("!6H", msg[:12])
    if flags & 0x8000:
        return None, "drop response"
    opcode = (flags >> 11) & 0xF
    rd = flags & 0x0100
    try:
        qname, offset = _read_name(msg, 12) if qdcount >= 1 else ("", 12)
        qtype, qclass = struct.unpack("!HH", msg[offset:offset + 4]) if qdcount >= 1 else (0, 0)
    except (ValueError, IndexError, struct.error, UnicodeDecodeError):
        return None, "drop unparsable"
    question = msg[12:offset + 4] if qdcount >= 1 else b""
    records = None
    if opcode == 0 and qdcount == 1 and qclass == CLASS_IN:
        records = answers(qname, qtype)
    rcode = RCODE_NOERROR if records is not None else RCODE_REFUSED
    # QR=1, the opcode echoed, AA=1 on an answer, RD echoed, RA=0 always, the rcode.
    out_flags = 0x8000 | (opcode << 11) | rd | rcode
    if records is not None:
        out_flags |= 0x0400
    header = struct.pack("!6H", qid, out_flags, 1 if question else 0,
                         len(records or ()), 0, 0)
    line = f"q {qname or '-'} {TYPE_NAMES.get(qtype, qtype)} rcode={rcode}"
    return header + question + b"".join(records or ()), line


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", PORT))
    print(f"lab-dns listening on udp/{PORT} zone {ZONE}", flush=True)
    while True:
        msg, peer = sock.recvfrom(4096)
        reply, line = respond(msg)
        print(f"{peer[0]} {line}", flush=True)
        if reply is not None:
            sock.sendto(reply, peer)


if __name__ == "__main__":
    sys.exit(main())
