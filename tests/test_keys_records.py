"""Slice A tests: keys, records, petnames (CONTRACT.md verification bar)."""

import copy
import re
import unittest

from meshname.keys import (
    generate_keypair,
    mesh_name,
    short_name,
    sign,
    verify,
)
from meshname.petnames import PetnameBook
from meshname.records import (
    Record,
    RecordStore,
    create_record,
    is_expired,
    signing_payload,
    verify_record,
)

# RFC 8032 section 7.1 test vectors: (seed, public, message, signature) hex.
RFC8032_VECTORS = [
    (
        # TEST 1, empty message
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        # TEST 2, one-byte message
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        # TEST 3, two-byte message
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

NOW = 1_700_000_000.0


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for seed_hex, public_hex, message_hex, signature_hex in RFC8032_VECTORS:
            with self.subTest(public=public_hex[:8]):
                seed = bytes.fromhex(seed_hex)
                public = bytes.fromhex(public_hex)
                message = bytes.fromhex(message_hex)
                signature = bytes.fromhex(signature_hex)
                self.assertEqual(generate_keypair(seed).public, public)
                self.assertEqual(sign(seed, message), signature)
                self.assertTrue(verify(public, message, signature))

    def test_sign_verify_roundtrip(self):
        keypair = generate_keypair(bytes(range(32)))
        signature = sign(keypair.seed, b"hello mesh")
        self.assertEqual(len(signature), 64)
        self.assertTrue(verify(keypair.public, b"hello mesh", signature))
        self.assertFalse(verify(keypair.public, b"hello mesh!", signature))

    def test_deterministic_seed_and_random_seed(self):
        self.assertEqual(
            generate_keypair(b"\x01" * 32), generate_keypair(b"\x01" * 32)
        )
        first, second = generate_keypair(), generate_keypair()
        self.assertEqual(len(first.seed), 32)
        self.assertEqual(len(first.public), 32)
        self.assertNotEqual(first.public, second.public)

    def test_verify_never_raises_on_malformed_input(self):
        keypair = generate_keypair(b"\x02" * 32)
        signature = sign(keypair.seed, b"msg")
        bad_cases = [
            (b"", b"msg", signature),
            (keypair.public[:31], b"msg", signature),
            (keypair.public, b"msg", signature[:63]),
            (keypair.public, b"msg", signature + b"\x00"),
            (keypair.public, b"msg", b"\xff" * 64),
            (b"\xff" * 32, b"msg", signature),
            (None, b"msg", signature),
            (keypair.public, None, signature),
            (keypair.public, b"msg", None),
            ("not-bytes", b"msg", signature),
        ]
        for public, message, sig in bad_cases:
            with self.subTest(public=repr(public)[:20], sig=repr(sig)[:20]):
                self.assertFalse(verify(public, message, sig))

    def test_tampered_signature_rejected(self):
        keypair = generate_keypair(b"\x03" * 32)
        signature = bytearray(sign(keypair.seed, b"msg"))
        signature[10] ^= 0x01
        self.assertFalse(verify(keypair.public, b"msg", bytes(signature)))


class TestMeshName(unittest.TestCase):
    def test_format_and_determinism(self):
        keypair = generate_keypair(b"\x04" * 32)
        name = mesh_name(keypair.public)
        # "m" + 52 base32 chars + ".mesh"
        self.assertEqual(len(name), 58)
        self.assertIsNotNone(re.fullmatch(r"m[a-z2-7]{52}\.mesh", name))
        self.assertEqual(name, mesh_name(keypair.public))
        self.assertEqual(name, mesh_name(bytes(keypair.public)))

    def test_different_keys_different_names(self):
        self.assertNotEqual(
            mesh_name(generate_keypair(b"\x05" * 32).public),
            mesh_name(generate_keypair(b"\x06" * 32).public),
        )

    def test_short_name_is_base32_prefix(self):
        keypair = generate_keypair(b"\x07" * 32)
        short = short_name(keypair.public)
        self.assertEqual(len(short), 12)
        self.assertEqual(short, mesh_name(keypair.public)[1:13])


class TestRecords(unittest.TestCase):
    def setUp(self):
        self.keypair = generate_keypair(b"\x08" * 32)
        self.record = create_record(
            self.keypair, ["10.0.0.1:4000"], seq=1, ttl=3600, now=NOW
        )

    def test_create_and_verify(self):
        self.assertEqual(self.record.name, mesh_name(self.keypair.public))
        self.assertEqual(self.record.public_key, self.keypair.public.hex())
        self.assertTrue(verify_record(self.record))

    def test_to_dict_from_dict_roundtrip(self):
        restored = Record.from_dict(self.record.to_dict())
        self.assertEqual(restored, self.record)
        self.assertTrue(verify_record(restored))

    def test_signing_payload_is_canonical(self):
        payload = signing_payload(self.record)
        self.assertEqual(payload, signing_payload(self.record.to_dict()))
        self.assertNotIn(b"signature", payload)
        self.assertNotIn(b" ", payload)  # compact separators

    def test_tampered_record_rejected(self):
        for mutate in (
            lambda r: setattr(r, "endpoints", ["10.0.0.99:4000"]),
            lambda r: setattr(r, "seq", 99),
            lambda r: setattr(r, "ttl", 999999),
            lambda r: setattr(r, "issued_at", NOW + 1000),
        ):
            tampered = copy.deepcopy(self.record)
            mutate(tampered)
            self.assertFalse(verify_record(tampered))

    def test_name_key_mismatch_rejected(self):
        other = generate_keypair(b"\x09" * 32)
        # Attacker signs a record claiming the victim's name with their key.
        forged = create_record(other, ["10.0.0.99:4000"], seq=1, now=NOW)
        forged.name = self.record.name
        self.assertFalse(verify_record(forged))
        # And a record whose key is swapped after signing.
        swapped = copy.deepcopy(self.record)
        swapped.public_key = other.public.hex()
        self.assertFalse(verify_record(swapped))

    def test_verify_record_never_raises(self):
        for bad in (None, "record", 42, Record(name="x", public_key="zz")):
            self.assertFalse(verify_record(bad))

    def test_expiry(self):
        self.assertFalse(is_expired(self.record, NOW))
        self.assertFalse(is_expired(self.record, NOW + 3600))
        self.assertTrue(is_expired(self.record, NOW + 3600.001))


class TestRecordStore(unittest.TestCase):
    def setUp(self):
        self.keypair = generate_keypair(b"\x0a" * 32)
        self.store = RecordStore()
        self.record = create_record(
            self.keypair, ["10.0.0.1:4000"], seq=1, ttl=3600, now=NOW
        )

    def test_put_get_names_digest(self):
        self.assertTrue(self.store.put(self.record, now=NOW))
        self.assertIs(self.store.get(self.record.name), self.record)
        self.assertEqual(self.store.names(), [self.record.name])
        self.assertEqual(self.store.digest(), {self.record.name: 1})
        self.assertIsNone(self.store.get("m" + "a" * 52 + ".mesh"))

    def test_equal_seq_identical_is_noop_false(self):
        self.assertTrue(self.store.put(self.record, now=NOW))
        self.assertFalse(self.store.put(copy.deepcopy(self.record), now=NOW))

    def test_seq_replay_and_rollback_rejected(self):
        newer = create_record(
            self.keypair, ["10.0.0.2:4000"], seq=2, ttl=3600, now=NOW
        )
        self.assertTrue(self.store.put(newer, now=NOW))
        # Replay of the older record, and a different record at equal seq.
        self.assertFalse(self.store.put(self.record, now=NOW))
        rival = create_record(
            self.keypair, ["10.0.0.3:4000"], seq=2, ttl=3600, now=NOW
        )
        self.assertFalse(self.store.put(rival, now=NOW))
        self.assertEqual(self.store.get(self.record.name).endpoints, ["10.0.0.2:4000"])

    def test_newer_seq_accepted(self):
        self.assertTrue(self.store.put(self.record, now=NOW))
        newer = create_record(
            self.keypair, ["10.0.0.2:4000"], seq=2, ttl=3600, now=NOW
        )
        self.assertTrue(self.store.put(newer, now=NOW))
        self.assertEqual(self.store.digest(), {self.record.name: 2})

    def test_expired_rejected(self):
        self.assertFalse(self.store.put(self.record, now=NOW + 3601))
        self.assertEqual(self.store.names(), [])

    def test_forged_rejected(self):
        forged = copy.deepcopy(self.record)
        forged.endpoints = ["10.0.0.99:4000"]
        self.assertFalse(self.store.put(forged, now=NOW))
        self.assertEqual(self.store.names(), [])

    def test_records_newer_than(self):
        other = generate_keypair(b"\x0b" * 32)
        other_record = create_record(other, ["10.0.0.5:4000"], seq=3, now=NOW)
        self.store.put(self.record, now=NOW)
        self.store.put(other_record, now=NOW)
        self.assertEqual(
            {r.name for r in self.store.records_newer_than({})},
            {self.record.name, other_record.name},
        )
        self.assertEqual(
            [r.name for r in self.store.records_newer_than({self.record.name: 1})],
            [other_record.name],
        )
        self.assertEqual(
            self.store.records_newer_than(
                {self.record.name: 1, other_record.name: 3}
            ),
            [],
        )
        # A peer behind on seq gets the newer record.
        self.assertEqual(
            [r.name for r in self.store.records_newer_than({other_record.name: 2, self.record.name: 1})],
            [other_record.name],
        )


class TestPetnames(unittest.TestCase):
    def setUp(self):
        self.book = PetnameBook()
        self.alice = mesh_name(generate_keypair(b"\x0c" * 32).public)
        self.mallory = mesh_name(generate_keypair(b"\x0d" * 32).public)

    def test_set_resolve_remove_all(self):
        self.book.set("alice", self.alice)
        self.assertEqual(self.book.resolve("alice"), self.alice)
        self.assertIsNone(self.book.resolve("bob"))
        self.assertEqual(self.book.all(), {"alice": self.alice})
        self.assertTrue(self.book.remove("alice"))
        self.assertFalse(self.book.remove("alice"))
        self.assertIsNone(self.book.resolve("alice"))

    def test_lowercase_normalised(self):
        self.book.set("Alice", self.alice)
        self.assertEqual(self.book.resolve("ALICE"), self.alice)
        self.assertEqual(self.book.resolve(" alice "), self.alice)
        self.assertEqual(list(self.book.all()), ["alice"])

    def test_same_binding_is_noop(self):
        self.book.set("alice", self.alice)
        self.book.set("alice", self.alice)  # must not raise
        self.assertEqual(self.book.resolve("alice"), self.alice)

    def test_hijack_guard(self):
        self.book.set("alice", self.alice)
        with self.assertRaises(ValueError):
            self.book.set("alice", self.mallory)
        # Original binding survives the rejected rebind.
        self.assertEqual(self.book.resolve("alice"), self.alice)

    def test_force_rebind(self):
        self.book.set("alice", self.alice)
        self.book.set("alice", self.mallory, force=True)
        self.assertEqual(self.book.resolve("alice"), self.mallory)

    def test_all_returns_copy(self):
        self.book.set("alice", self.alice)
        snapshot = self.book.all()
        snapshot["alice"] = self.mallory
        self.assertEqual(self.book.resolve("alice"), self.alice)


if __name__ == "__main__":
    unittest.main()
