"""Synthetic, hardware-free acceptance tests for mogeosh_ref."""
import hashlib
import struct
import unittest
import zlib
from mogeosh_ref.gpt import parse_gpt_header, find_partition
from mogeosh_ref.sparse import parse_sparse, apply_layers, SparseError
from mogeosh_ref.avb import Descriptor, verify_hash_descriptor, parse_vbmeta
from mogeosh_ref.firehose import parse_response, xml_command, sahara_packet, parse_sahara_packet
from mogeosh_ref.safety import WritePlan, check_plan


def sparse(chunks, block=4):
    body = bytearray(); blocks = 0
    for kind, count, payload in chunks:
        body += struct.pack("<HHII", kind, 0, count, 12 + len(payload)) + payload
        if kind != 0xcac4: blocks += count
    header = struct.pack("<IHHHHIIII", 0xed26ff3a, 1, 0, 28, 12, block, blocks,
                         len(chunks), 0)
    return header + body

class ReferenceTests(unittest.TestCase):
    def test_gpt_crc_and_find(self):
        entry = bytearray(128)
        entry[:16] = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
        entry[16:32] = bytes.fromhex("00112233445566778899aabbccddeeff")
        struct.pack_into("<QQQ", entry, 32, 10, 20, 0)
        entry[56:64] = "boot".encode("utf-16le")
        entries = bytes(entry)
        h = bytearray(92); h[:8] = b"EFI PART"
        struct.pack_into("<IIII", h, 8, 0x10000, 92, 0, 0)
        struct.pack_into("<QQQQ", h, 24, 1, 99, 34, 90)
        h[56:72] = bytes.fromhex("00112233445566778899aabbccddeeff")
        struct.pack_into("<QIII", h, 72, 2, 1, 128, zlib.crc32(entries) & 0xffffffff)
        struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xffffffff)
        gpt = parse_gpt_header(bytes(h), entries)
        self.assertTrue(gpt.valid)
        self.assertEqual(find_partition(gpt, "BOOT").first_lba, 10)

    def test_sparse_layer_preserves_dont_care_and_checks_size(self):
        a = sparse([(0xcac1, 1, b"base"), (0xcac3, 1, b"")])
        b = sparse([(0xcac3, 1, b""), (0xcac2, 1, b"Z\0\0\0")])
        self.assertEqual(apply_layers([a, b], expected_size=8), b"baseZ\0\0\0")
        with self.assertRaises(SparseError): apply_layers([a], expected_size=9)

    def test_avb_hash_descriptor(self):
        part, salt = b"image", b"salt"
        d = Descriptor(2, {"hash_algorithm": "sha256", "image_size": len(part),
                           "salt": salt, "digest": hashlib.sha256(salt + part).digest()})
        self.assertTrue(verify_hash_descriptor(d, part))
        self.assertFalse(verify_hash_descriptor(d, part + b"!"))
        vb = bytearray(256); vb[:4] = b"AVB0"
        struct.pack_into(">IIQQI", vb, 4, 1, 0, 0, 0, 0)
        self.assertEqual(parse_vbmeta(bytes(vb)).algorithm_type, 0)
        # Property descriptor: key, NUL, value, NUL, zero padding; descriptor offset 0.
        key, value = b"com.android.build.boot.os_version", b"14"
        prop = struct.pack(">QQ", len(key), len(value)) + key + b"\0" + value + b"\0"
        while len(prop) % 8: prop += b"\0"
        desc = struct.pack(">QQ", 0, len(prop)) + prop
        meta = bytearray(256 + len(desc)); meta[:4] = b"AVB0"
        struct.pack_into(">IIQQI", meta, 4, 1, 0, 0, 0, 0)
        struct.pack_into(">Q", meta, 20, len(desc))       # auxiliary_data_block_size
        struct.pack_into(">QQ", meta, 96, 0, len(desc))   # descriptors_offset/size
        meta[256:] = desc
        parsed = parse_vbmeta(bytes(meta))
        self.assertEqual(parsed.descriptors[0].data["value"], "14")

    def test_firehose_response_and_sahara(self):
        response = parse_response('<response value="ACK" rawmode="true"><log>ok</log></response>')
        self.assertEqual(response.kind, "rawmode")
        self.assertEqual(response.log, ("ok",))
        self.assertIn(b'command="read"', xml_command("read", {"SECTOR_SIZE": 512}))
        with self.assertRaises(PermissionError): xml_command("program")
        self.assertEqual(parse_sahara_packet(sahara_packet(7, b"x")), (7, b"x"))

    def test_plan_requires_known_profile_backup_and_safe_partition(self):
        args = dict(target_profile="p", model="M", lun=0, start=1, sectors=2,
                    source_sha256="a" * 64, partition="system", backup_verified=True)
        self.assertTrue(check_plan(WritePlan(**args), known_profiles={"p": "m"}, read_only=False).allowed)
        self.assertFalse(check_plan(WritePlan(**{**args, "partition": "modemst1"}),
                                    known_profiles={"p": "m"}, read_only=False).allowed)
        self.assertFalse(check_plan(WritePlan(**args), known_profiles=None, read_only=False).allowed)

if __name__ == "__main__": unittest.main()
