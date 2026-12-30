"""Android sparse image parsing and sparse-layer composition."""
from __future__ import annotations
from dataclasses import dataclass
import struct
import zlib

MAGIC = 0xed26ff3a
RAW, FILL, DONT_CARE, CRC32 = 0xcac1, 0xcac2, 0xcac3, 0xcac4
class SparseError(ValueError):
    pass

@dataclass(frozen=True)
class SparseImage:
    block_size: int
    total_blocks: int
    chunks: tuple[tuple[int, bytes | int | None], ...]

def parse_sparse(data: bytes, *, verify_crc: bool = True) -> SparseImage:
    if len(data) < 28: raise SparseError("truncated sparse header")
    magic, major, minor, file_h, chunk_h, block, total, n_chunks, checksum = struct.unpack_from("<IHHHHIIII", data)
    if magic != MAGIC or major != 1: raise SparseError("unsupported sparse format")
    if file_h < 28 or chunk_h < 12 or block == 0: raise SparseError("invalid sparse geometry")
    if len(data) < file_h: raise SparseError("truncated sparse file header")
    pos, blocks, chunks = file_h, 0, []
    expanded_crc = 0
    for _ in range(n_chunks):
        if pos + chunk_h > len(data): raise SparseError("truncated chunk header")
        kind, _reserved, count, total_size = struct.unpack_from("<HHII", data, pos)
        if total_size < chunk_h: raise SparseError("invalid chunk size")
        payload_start, payload_end = pos + chunk_h, pos + total_size
        if payload_end > len(data): raise SparseError("truncated chunk payload")
        payload = data[payload_start:payload_end]
        span = count * block
        if kind == RAW:
            if len(payload) != span: raise SparseError("RAW size mismatch")
            value = payload; expanded_crc = zlib.crc32(payload, expanded_crc)
        elif kind == FILL:
            if len(payload) != 4: raise SparseError("FILL requires 4-byte pattern")
            value = struct.unpack("<I", payload)[0]
            # CRC is calculated incrementally to avoid materializing large spans.
            word = payload
            remaining = span
            while remaining:
                piece = (word * min(65536, (remaining + 3)//4))[:remaining]
                expanded_crc = zlib.crc32(piece, expanded_crc); remaining -= len(piece)
        elif kind == DONT_CARE:
            if payload: raise SparseError("DONT_CARE has payload")
            value = None
            remaining = span
            while remaining:
                piece = b"\0" * min(65536, remaining)
                expanded_crc = zlib.crc32(piece, expanded_crc); remaining -= len(piece)
        elif kind == CRC32:
            if count != 0 or len(payload) != 4: raise SparseError("invalid CRC32 chunk")
            expected, = struct.unpack("<I", payload)
            if verify_crc and expected != (expanded_crc & 0xffffffff): raise SparseError("chunk CRC32 mismatch")
            value = expected
        else: raise SparseError(f"unknown sparse chunk type 0x{kind:04x}")
        chunks.append((span, value)); blocks += count; pos = payload_end
    if blocks != total: raise SparseError("total block count mismatch")
    if pos != len(data): raise SparseError("trailing bytes after sparse image")
    if checksum and verify_crc and checksum != (expanded_crc & 0xffffffff): raise SparseError("image checksum mismatch")
    return SparseImage(block, total, tuple(chunks))

def materialize(image: SparseImage, base: bytes | None = None) -> bytes:
    size = image.block_size * image.total_blocks
    if base is not None and len(base) != size: raise SparseError("base image size mismatch")
    out = bytearray(base if base is not None else b"\0" * size)
    offset = 0
    for span, value in image.chunks:
        if value is None: pass  # preserve previous layer data, or initial zeros
        elif isinstance(value, bytes): out[offset:offset+span] = value
        else:
            word = struct.pack("<I", value)
            out[offset:offset+span] = (word * ((span+3)//4))[:span]
        offset += span
    return bytes(out)

def apply_layers(layers: list[bytes], *, expected_size: int | None = None) -> bytes:
    """Apply sparse layers in caller order (e.g. super 0, then 1, then 2)."""
    result = None
    for raw in layers:
        image = parse_sparse(raw)
        if expected_size is not None and image.block_size * image.total_blocks != expected_size:
            raise SparseError("layer size does not match expected size")
        if result is not None and len(result) != image.block_size * image.total_blocks:
            raise SparseError("layer geometry differs from previous layer")
        result = materialize(image, result)
    if result is None: raise SparseError("no sparse layers supplied")
    return result

def export_raw(image: SparseImage, base: bytes | None = None) -> bytes:
    return materialize(image, base)
