"""Firehose/Sahara protocol reference helpers; no transport or command sending."""
from __future__ import annotations
from dataclasses import dataclass
import struct
import xml.etree.ElementTree as ET

class ProtocolError(ValueError): pass
READ_COMMANDS = frozenset({"configure", "getstorageinfo", "nop", "read", "peek"})
WRITE_COMMANDS = frozenset({"program", "erase", "patch", "setbootable", "power", "reset"})
@dataclass(frozen=True)
class Response:
    kind: str
    attributes: dict[str, str]
    log: tuple[str, ...]

def parse_response(xml: bytes | str) -> Response:
    # stdlib ElementTree does not resolve external entities; XML is parsed as data only.
    try: root = ET.fromstring(xml)
    except ET.ParseError as exc: raise ProtocolError("invalid Firehose XML") from exc
    logs = tuple((el.text or "").strip() for el in root.iter() if el.tag.rsplit("}", 1)[-1].lower() == "log")
    attrs = {k.rsplit("}", 1)[-1]: v for k, v in root.attrib.items()}
    tag = root.tag.rsplit("}", 1)[-1].lower()
    if tag == "response":
        value = attrs.get("value", "").lower()
        kind = "ack" if value == "ack" else "nak" if value == "nak" else "response"
        mode = attrs.get("rawmode", "").lower()
        if mode in {"true", "1", "yes"}: kind = "rawmode"
    else: kind = tag
    return Response(kind, attrs, logs)

def xml_command(name: str, attributes: dict[str, object] | None = None, *, policy_approved: bool = False) -> bytes:
    """Build allowlisted XML only. Write-class commands require explicit approval.

    This function constructs bytes only and never sends them to a device.
    """
    command = name.casefold()
    if command not in READ_COMMANDS and command not in WRITE_COMMANDS:
        raise ProtocolError("command is not allowlisted")
    if command in WRITE_COMMANDS and not policy_approved:
        raise PermissionError("write command blocked: policy approval required")
    root = ET.Element("data")
    attrs = {"command": command}
    for key, value in (attributes or {}).items():
        if not key.isidentifier(): raise ProtocolError("invalid XML attribute name")
        attrs[key] = str(value)
    node = ET.SubElement(root, "command", attrs)
    return ET.tostring(node, encoding="utf-8", short_empty_elements=True)

SAHARA_HEADER = struct.Struct("<II")
def sahara_packet(command: int, payload: bytes = b"") -> bytes:
    """Encode a generic Sahara packet (command id, total packet length, payload)."""
    if not 0 <= command <= 0xffffffff: raise ProtocolError("invalid Sahara command")
    return SAHARA_HEADER.pack(command, SAHARA_HEADER.size + len(payload)) + payload

def parse_sahara_packet(packet: bytes) -> tuple[int, bytes]:
    if len(packet) < SAHARA_HEADER.size: raise ProtocolError("truncated Sahara header")
    command, length = SAHARA_HEADER.unpack_from(packet)
    if length != len(packet): raise ProtocolError("Sahara packet length mismatch")
    return command, packet[SAHARA_HEADER.size:]
