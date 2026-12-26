"""Ask a printer about itself: TCP reachability plus standard Printer MIB values over SNMP v1."""
import os
import socket

from .store import Invalid

OIDS = {"description": "1.3.6.1.2.1.25.3.2.1.3.1",   # hrDeviceDescr
        "system": "1.3.6.1.2.1.1.1.0",                # sysDescr
        "serial": "1.3.6.1.2.1.43.5.1.1.17.1"}        # prtGeneralSerialNumber


def tlv(tag, body):
    n = len(body)
    length = bytes([n]) if n < 128 else bytes([0x80 | len(b := n.to_bytes((n.bit_length() + 7) // 8, "big"))]) + b
    return bytes([tag]) + length + body


def read(data, at=0):
    """Returns (tag, body, next offset)."""
    tag, n, at = data[at], data[at + 1], at + 2
    if n & 0x80:
        size = n & 0x7F
        n, at = int.from_bytes(data[at:at + size], "big"), at + size
    if at + n > len(data):
        raise ValueError("truncated reply")
    return tag, data[at:at + n], at + n


def encode_oid(oid):
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        while p := p >> 7:
            chunk.append(0x80 | (p & 0x7F))
        out += bytes(reversed(chunk))
    return bytes(out)


def snmp_get(host, oid, community="public", port=161, timeout=2.0):
    """The value as text or int, or None if the printer does not answer or has no such value."""
    binding = tlv(0x30, tlv(0x06, encode_oid(oid)) + tlv(0x05, b""))
    pdu = tlv(0xA0, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, binding))
    message = tlv(0x30, tlv(0x02, b"\x00") + tlv(0x04, community.encode()) + pdu)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.send(message)
            reply = s.recv(4096)
        body = read(reply)[1]
        at = read(body)[2]              # version
        at = read(body, at)[2]          # community
        pdu = read(body, at)[1]
        at = read(pdu)[2]               # request id
        _, error, at = read(pdu, at)
        at = read(pdu, at)[2]           # error index
        if int.from_bytes(error, "big"):
            return None
        binding = read(read(pdu, at)[1])[1]
        tag, value, _ = read(binding, read(binding)[2])
        if tag == 0x04:
            return value.decode("utf-8", "replace").strip("\x00 ")
        if tag in (0x02, 0x41, 0x42):  # integer (signed), counter, gauge
            return int.from_bytes(value, "big", signed=tag == 0x02)
        return None
    except (OSError, ValueError, IndexError):
        return None


def snmp_set(host, oid, value, community="private", port=161, timeout=2.0):
    """SNMP v1 SET of an OctetString value. Raises OSError/ValueError if it is rejected."""
    body = tlv(0x04, value.encode()[:255])
    binding = tlv(0x30, tlv(0x06, encode_oid(oid)) + body)
    pdu = tlv(0xA3, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, binding))
    message = tlv(0x30, tlv(0x02, b"\x00") + tlv(0x04, community.encode()) + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.send(message)
        reply = s.recv(4096)
    body = read(reply)[1]
    at = read(body)[2]; at = read(body, at)[2]
    pdu = read(body, at)[1]
    at = read(pdu)[2]
    _, error, _ = read(pdu, at)
    if int.from_bytes(error, "big"):
        raise ValueError(f"printer returned SNMP error code {int.from_bytes(error, 'big')}")


SNMP_FIELDS = {"contact": "1.3.6.1.2.1.1.4.0", "location": "1.3.6.1.2.1.1.6.0"}


def bulk_set(printers, printer_ids, field, value, community, saved_community=lambda pid: None, setter=None):
    """Applies one field to each printer over SNMP. Returns {printer name: success}.

    `community` is used when given (the bulk form's own field); otherwise each printer's
    saved SNMP community (from the vault) is used, falling back to "private". `setter`, if
    given, is called instead of a direct snmp_set (e.g. to relay through an on-site agent for
    a printer the server itself cannot reach): setter(printer, oid, value, community) -> bool.
    """
    if field not in SNMP_FIELDS:
        raise Invalid("Choose contact or location.")
    if not printer_ids:
        raise Invalid("Choose at least one printer.")
    results = {}
    for pid in printer_ids:
        printer = printers.get(pid)
        if not printer:
            continue
        used_community = community or saved_community(pid) or "private"
        try:
            if setter:
                results[printer["name"]] = bool(setter(printer, SNMP_FIELDS[field], value, used_community))
            else:
                snmp_set(printer["address"], SNMP_FIELDS[field], value, used_community)
                results[printer["name"]] = True
        except (OSError, ValueError, Invalid):
            results[printer["name"]] = False
    return results


def query(printer, snmp_port=161, saved_community=None):
    target = 515 if printer["protocol"] == "lpr" else printer["port"]
    try:
        with socket.create_connection((printer["address"], target), timeout=3):
            reachable = True
    except OSError:
        reachable = False
    community = saved_community or os.environ.get("SNMP_COMMUNITY", "public")
    result = {"port": target, "reachable": reachable}
    for key, oid in OIDS.items():
        result[key] = snmp_get(printer["address"], oid, community, snmp_port)
        if result[key] is None and key == "description" and not reachable:
            break  # nothing is answering; do not wait on the rest
    return result
