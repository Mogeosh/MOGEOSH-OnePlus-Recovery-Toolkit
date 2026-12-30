"""AVB vbmeta metadata parsing and SHA-256 hash-descriptor verification.

This module does not verify AVB signatures/RSA and must not be used to claim
cryptographic authenticity of vbmeta.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import struct

class AVBError(ValueError): pass
@dataclass(frozen=True)
class Descriptor:
    tag: int
    data: dict[str, object]
@dataclass(frozen=True)
class Vbmeta:
    major: int
    minor: int
    algorithm_type: int
    rollback_index: int
    flags: int
    descriptors: tuple[Descriptor, ...]


def parse_vbmeta(data: bytes) -> Vbmeta:
    if len(data) < 256 or data[:4] != b"AVB0": raise AVBError("missing/truncated AVB0 header")
    major, minor = struct.unpack_from(">II", data, 4)
    auth_size, aux_size, algorithm = struct.unpack_from(">QQI", data, 12)
    desc_offset, desc_size = struct.unpack_from(">QQ", data, 96)
    rollback = struct.unpack_from(">Q", data, 112)[0]
    flags = struct.unpack_from(">I", data, 120)[0]
    if 256 + auth_size + aux_size > len(data): raise AVBError("truncated vbmeta blocks")
    if desc_offset + desc_size > aux_size: raise AVBError("descriptor range exceeds auxiliary block")
    aux = data[256 + auth_size:256 + auth_size + aux_size]
    descriptors = []
    pos, end = desc_offset, desc_offset + desc_size
    while pos < end:
        if pos + 16 > end: raise AVBError("truncated descriptor header")
        tag, nbytes = struct.unpack_from(">QQ", aux, pos)
        nxt = pos + 16 + nbytes
        if nxt > end: raise AVBError("descriptor exceeds descriptor area")
        payload = aux[pos+16:nxt]
        if tag == 2: # hash descriptor
            if len(payload) < 116: raise AVBError("truncated hash descriptor")
            image_size = struct.unpack_from(">Q", payload)[0]
            alg = payload[8:40].split(b"\0", 1)[0].decode("ascii", "replace")
            plen, slen, dlen, dflags = struct.unpack_from(">IIII", payload, 40)
            if 116 + plen + slen + dlen > len(payload): raise AVBError("invalid hash descriptor lengths")
            p = 116
            part = payload[p:p+plen].decode("utf-8", "replace"); p += plen
            salt, digest = payload[p:p+slen], payload[p+slen:p+slen+dlen]
            descriptors.append(Descriptor(tag, {"partition_name": part, "image_size": image_size,
                "hash_algorithm": alg, "salt": salt, "digest": digest, "flags": dflags}))
        elif tag == 4: # chain partition descriptor
            if len(payload) < 76: raise AVBError("truncated chain descriptor")
            location, plen, klen = struct.unpack_from(">III", payload)
            if 76 + plen + klen > len(payload): raise AVBError("invalid chain descriptor lengths")
            descriptors.append(Descriptor(tag, {"rollback_index_location": location,
                "partition_name": payload[76:76+plen].decode("utf-8", "replace"),
                "public_key": payload[76+plen:76+plen+klen]}))
        elif tag == 0: # property descriptor
            if len(payload) < 18: raise AVBError("truncated property descriptor")
            klen, vlen = struct.unpack_from(">QQ", payload)
            key_end = 16 + klen
            value_start = key_end + 1
            value_end = value_start + vlen
            if value_end + 1 > len(payload) or payload[key_end] != 0 or payload[value_end] != 0:
                raise AVBError("invalid property lengths or terminators")
            key = payload[16:key_end].decode("utf-8", "replace")
            value = payload[value_start:value_end].decode("utf-8", "replace")
            descriptors.append(Descriptor(tag, {"key": key, "value": value}))
        else:
            descriptors.append(Descriptor(tag, {"raw": payload}))
        pos = nxt
    return Vbmeta(major, minor, algorithm, rollback, flags, tuple(descriptors))

def verify_hash_descriptor(descriptor: Descriptor, partition: bytes) -> bool:
    if descriptor.tag != 2: raise AVBError("descriptor is not a hash descriptor")
    fields = descriptor.data
    algorithm = str(fields["hash_algorithm"])
    if algorithm != "sha256": raise AVBError("only SHA-256 hash descriptors are supported")
    if len(partition) != fields["image_size"]: return False
    return hashlib.sha256(bytes(fields["salt"]) + partition).digest() == fields["digest"]
