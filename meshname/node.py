"""A single MeshName node.

Simulation-scale prototype (see SPEC.md): a node owns a keypair, a
:class:`~meshname.records.RecordStore` of verified records it has learned,
and a set of peer ids it gossips with.  Verify-first is the core rule --
a record that does not verify against its self-certifying name is dropped
(and counted) before it can be stored or forwarded, so forgeries die at
the first honest node instead of amplifying through gossip.
"""

from __future__ import annotations

from .keys import KeyPair, generate_keypair, mesh_name
from .records import Record, RecordStore, create_record, verify_record


class Node:
    """One participant in the mesh.

    Parameters
    ----------
    node_id:
        Simulation-local identifier (e.g. ``"node-3"``).  This is *not* the
        mesh name; the mesh name is derived from the keypair (see
        :attr:`name`) and is the only globally meaningful identifier.
    keypair:
        Existing :class:`~meshname.keys.KeyPair`; a fresh one is generated
        when omitted.
    endpoints:
        Where this node can be reached, as published in its own record.
        Defaults to ``["mesh://<node_id>"]``.

    Attributes
    ----------
    store:
        :class:`~meshname.records.RecordStore` of verified records held.
    peers:
        Ids of neighbouring nodes (populated by
        :class:`~meshname.network.Network`).
    alive:
        ``False`` after churn kills the node; dead nodes neither send,
        receive, forward, nor answer queries.
    seq:
        Version counter for this node's own record.  Starts at 0; the
        first own record is seq 1 and every :meth:`set_endpoints` call
        increments it, so newer endpoint sets always win over replays of
        older records.
    dropped_forgeries:
        Count of received records that failed verification.
    """

    def __init__(
        self,
        node_id: str,
        keypair: KeyPair | None = None,
        endpoints: list[str] | None = None,
    ) -> None:
        self.node_id = node_id
        self.keypair = keypair if keypair is not None else generate_keypair()
        self.endpoints: list[str] = (
            list(endpoints) if endpoints is not None else [f"mesh://{node_id}"]
        )
        self.store = RecordStore()
        self.peers: set[str] = set()
        self.alive = True
        self.seq = 0
        self.dropped_forgeries = 0
        self._own_record: Record | None = None

    # -- identity ---------------------------------------------------------

    @property
    def name(self) -> str:
        """This node's self-certifying mesh name (derived from its key)."""
        return mesh_name(self.keypair.public)

    # Alias matching the keys.mesh_name() terminology.
    mesh_name = name

    @property
    def public_key(self) -> str:
        """Hex-encoded Ed25519 public key owning :attr:`name`."""
        return self.keypair.public.hex()

    # -- own record --------------------------------------------------------

    def own_record(self, now: float | None = None) -> Record:
        """Return this node's own signed record, creating it on first use.

        Repeated calls return the same record (same ``seq``) until
        :meth:`set_endpoints` publishes a newer one.  The record is also
        placed in the node's own store so gossip and local resolution see
        it like any other held record.
        """
        if self._own_record is None:
            self.seq += 1
            self._own_record = create_record(
                self.keypair, list(self.endpoints), seq=self.seq, now=now
            )
            # Store it (verify-first path inside RecordStore).  ``now`` is
            # passed through so simulation-clock records (issued_at=0) are
            # not judged expired against the wall clock.
            self.store.put(self._own_record, now=now)
        return self._own_record

    def set_endpoints(
        self, endpoints: list[str], now: float | None = None
    ) -> Record:
        """Publish a new endpoint set: bump ``seq`` and refresh the record.

        Returns the new own record.  The incremented ``seq`` makes every
        previously gossiped copy of this node's record a replay that peers
        will reject in favour of this one.
        """
        self.endpoints = list(endpoints)
        self.seq += 1
        self._own_record = create_record(
            self.keypair, list(self.endpoints), seq=self.seq, now=now
        )
        self.store.put(self._own_record, now=now)
        return self._own_record

    # -- receiving ---------------------------------------------------------

    def receive(self, record: Record, now: float | None = None) -> bool:
        """Offer ``record`` to this node; return True iff it was stored.

        Verify-first: a record whose name does not match its public key or
        whose signature does not verify is dropped and counted in
        :attr:`dropped_forgeries`, never stored and therefore never
        forwarded.  Records that verify but are expired or replay an older
        (or identical) ``seq`` are also refused, by the store, but are not
        counted as forgeries.
        """
        # Exact duplicate of a record already held (which verified when it
        # was stored): a no-op, no need to re-verify.  A forged record
        # cannot take this path -- its content would differ.
        try:
            existing = self.store.get(record.name)
        except Exception:
            existing = None
        if existing is not None and existing == record:
            return False

        try:
            valid = verify_record(record)
        except Exception:
            valid = False
        if not valid:
            self.dropped_forgeries += 1
            return False
        return self.store.put(record, now=now)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        state = "alive" if self.alive else "dead"
        return f"Node({self.node_id!r}, {state}, peers={len(self.peers)})"
