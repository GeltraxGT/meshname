"""Signed MeshName records and the local record store.

A record binds a self-certifying mesh name to a list of endpoints.  It is
signed by the key that owns the name, carries a monotonic ``seq`` for
replay/rollback protection, and expires after ``ttl`` seconds.  A node
must reject a record when the name does not match the hash of the public
key, the signature does not verify, the record is expired, or ``seq`` is
not greater than the stored record for that name (SPEC.md section 3).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from meshname.keys import KeyPair, mesh_name, sign, verify

__all__ = [
    "Record",
    "signing_payload",
    "create_record",
    "verify_record",
    "is_expired",
    "RecordStore",
]


@dataclass
class Record:
    """A signed name -> endpoints binding."""

    name: str
    public_key: str  # hex, 32 bytes
    endpoints: list[str] = field(default_factory=list)
    seq: int = 1
    ttl: int = 3600  # seconds
    issued_at: float = 0.0  # Unix time of issue
    signature: str = ""  # hex, 64 bytes

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "public_key": self.public_key,
            "endpoints": list(self.endpoints),
            "seq": self.seq,
            "ttl": self.ttl,
            "issued_at": self.issued_at,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Record":
        if not isinstance(data, dict):
            raise ValueError("record data must be a dict")
        return cls(
            name=data["name"],
            public_key=data["public_key"],
            endpoints=list(data["endpoints"]),
            seq=data["seq"],
            ttl=data["ttl"],
            issued_at=data["issued_at"],
            signature=data["signature"],
        )


def signing_payload(record=None, **fields) -> bytes:
    """Return the canonical bytes that a record's signature covers.

    Canonical form: JSON with sorted keys and compact separators, UTF-8,
    over all fields except ``signature``.

    Accepts a :class:`Record`, a dict of record fields, or the fields as
    keyword arguments::

        signing_payload(record)
        signing_payload(record.to_dict())
        signing_payload(name=..., public_key=..., endpoints=...,
                        seq=..., ttl=..., issued_at=...)
    """
    if record is not None and fields:
        raise TypeError("pass either a record or keyword fields, not both")
    if record is None:
        data = dict(fields)
    elif isinstance(record, Record):
        data = record.to_dict()
    elif isinstance(record, dict):
        data = dict(record)
    else:
        raise TypeError("record must be a Record, a dict, or keyword fields")
    data.pop("signature", None)
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def create_record(
    keypair: KeyPair,
    endpoints,
    seq: int = 1,
    ttl: int = 3600,
    now: float | None = None,
) -> Record:
    """Create and sign a record for ``keypair``'s mesh name."""
    if now is None:
        now = time.time()
    record = Record(
        name=mesh_name(keypair.public),
        public_key=keypair.public.hex(),
        endpoints=list(endpoints),
        seq=int(seq),
        ttl=int(ttl),
        issued_at=float(now),
        signature="",
    )
    record.signature = sign(keypair.seed, signing_payload(record)).hex()
    return record


def _is_int(value) -> bool:
    # bool is a subclass of int; a JSON true is not a valid seq/ttl.
    return isinstance(value, int) and not isinstance(value, bool)


def verify_record(record) -> bool:
    """Return True iff the record's name matches its key and it is signed.

    Never raises on malformed input; returns False instead.  Expiry and
    ``seq`` freshness are separate checks (see :func:`is_expired` and
    :meth:`RecordStore.put`).
    """
    try:
        if not isinstance(record, Record):
            return False
        if not isinstance(record.name, str):
            return False
        if not isinstance(record.public_key, str):
            return False
        if not isinstance(record.signature, str):
            return False
        if not isinstance(record.endpoints, (list, tuple)):
            return False
        if not all(isinstance(e, str) for e in record.endpoints):
            return False
        if not _is_int(record.seq) or record.seq < 1:
            return False
        if not _is_int(record.ttl) or record.ttl < 0:
            return False
        if isinstance(record.issued_at, bool) or not isinstance(
            record.issued_at, (int, float)
        ):
            return False
        public = bytes.fromhex(record.public_key)
        signature = bytes.fromhex(record.signature)
        if len(public) != 32 or len(signature) != 64:
            return False
        # Self-certifying check: the key must actually own the name.
        if mesh_name(public) != record.name:
            return False
        # Normalise endpoints to a list so the payload matches what
        # create_record signed even if a tuple slipped in.
        payload_data = record.to_dict()
        payload_data["endpoints"] = list(record.endpoints)
        return verify(public, signing_payload(payload_data), signature)
    except Exception:
        return False


def is_expired(record: Record, now: float | None = None) -> bool:
    """Return True iff ``now > issued_at + ttl`` (SPEC.md section 3)."""
    if now is None:
        now = time.time()
    return now > record.issued_at + record.ttl


class RecordStore:
    """Local store of verified records, one (the newest) per name."""

    def __init__(self) -> None:
        self._records: dict[str, Record] = {}

    def put(self, record: Record, now: float | None = None) -> bool:
        """Store ``record`` if it is acceptable; return whether it was stored.

        Accepts only records that verify, are unexpired at ``now``, and
        have ``seq`` greater than any stored record for that name.  An
        equal-``seq`` record (identical or not) and any older record are
        rejected as replay/rollback, returning False.
        """
        if now is None:
            now = time.time()
        if not verify_record(record):
            return False
        if is_expired(record, now):
            return False
        existing = self._records.get(record.name)
        if existing is not None and record.seq <= existing.seq:
            return False
        self._records[record.name] = record
        return True

    def get(self, name: str) -> Record | None:
        """Return the stored record for ``name``, or None."""
        return self._records.get(name)

    def names(self) -> list[str]:
        """Return all stored names, sorted."""
        return sorted(self._records)

    def digest(self) -> dict[str, int]:
        """Return ``name -> seq`` for anti-entropy exchange."""
        return {name: record.seq for name, record in self._records.items()}

    def records_newer_than(self, digest: dict[str, int]) -> list[Record]:
        """Return stored records newer than ``digest`` (or absent from it).

        Sorted by name so anti-entropy replies are deterministic.
        """
        if not digest:
            digest = {}
        return [
            self._records[name]
            for name in sorted(self._records)
            if self._records[name].seq > digest.get(name, 0)
        ]

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, name: str) -> bool:
        return name in self._records
