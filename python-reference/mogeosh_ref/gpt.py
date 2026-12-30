"""GPT parsing and integrity checks (no disk I/O)."""
from __future__ import annotations
from dataclasses import dataclass
import struct
import zlib

class GPTError(ValueError):
    pass

@dataclass(frozen=True)
class Partition:
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    flags: int
    name: str

@dataclass(frozen=True)
class GPT:
    current_lba: int
    backup_lba: int
    first_usable_lba: int
    last_usable_lba: int
    disk_guid: str
    entry_lba: int
    entry_count: int
    entry_size: int
    partitions: tuple[Partition, ...]
    header_crc_ok: bool
    entries_crc_ok: bool

    @property
    def valid(self) -> bool:
        return self.header_crc_ok and self.entries_crc_ok

def _guid(raw: bytes) -> str:
    import uuid
    return str(uuid.UUID(bytes_le=raw))

def parse_gpt_header(header: bytes, entry_array: bytes) -> GPT:
    """Parse one GPT header and its supplied entry-array bytes; CRCs are reported."""
    if len(header) < 92 or header[:8] != b"EFI PART":
        raise GPTError("missing or truncated GPT header")
    revision, hsize, hcrc, _reserved = struct.unpack_from("<IIII", header, 8)
    if hsize < 92 or hsize > len(header):
        raise GPTError("invalid GPT header size")
    current, backup, first, last = struct.unpack_from("<QQQQ", header, 24)
    disk_guid = _guid(header[56:72])
    entry_lba, count, size, ecrc = struct.unpack_from("<QIII", header, 72)
    if size < 128 or size % 8 or count > 1_000_000:
        raise GPTError("invalid partition entry geometry")
    required = count * size
    if required > len(entry_array):
        raise GPTError("truncated partition entry array")
    raw_header = bytearray(header[:hsize]); raw_header[16:20] = b"\0" * 4
    header_ok = (zlib.crc32(raw_header) & 0xffffffff) == hcrc
    entries = entry_array[:required]
    entries_ok = (zlib.crc32(entries) & 0xffffffff) == ecrc
    parts = []
    for i in range(count):
        entry = entries[i*size:(i+1)*size]
        if entry[:16] == b"\0" * 16:
            continue
        type_guid, unique_guid = _guid(entry[:16]), _guid(entry[16:32])
        start, end, attrs = struct.unpack_from("<QQQ", entry, 32)
        name = entry[56: min(size, 128)].decode("utf-16le", errors="replace").split("\0", 1)[0]
        parts.append(Partition(type_guid, unique_guid, start, end, attrs, name))
    return GPT(current, backup, first, last, disk_guid, entry_lba, count, size,
               tuple(parts), header_ok, entries_ok)

def compare_gpt(primary: GPT, backup: GPT) -> bool:
    """True when both valid copies describe identical disk geometry and entries."""
    return primary.valid and backup.valid and (
        primary.disk_guid, primary.first_usable_lba, primary.last_usable_lba,
        primary.entry_count, primary.entry_size, primary.partitions
    ) == (
        backup.disk_guid, backup.first_usable_lba, backup.last_usable_lba,
        backup.entry_count, backup.entry_size, backup.partitions
    )

def find_partition(gpt: GPT, name: str) -> Partition | None:
    needle = name.casefold()
    return next((p for p in gpt.partitions if p.name.casefold() == needle), None)
