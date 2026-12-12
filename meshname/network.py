"""Discrete-event gossip simulation for MeshName.

Simulation-scale prototype (see SPEC.md): ``size`` nodes wired in a ring
plus seeded random extra links.  Records spread push-style on publish and
heal by digest anti-entropy; resolution is a local-store hit or a
breadth-first peer query.  Everything is deterministic given the seed:
topology, peer choices, per-hop latencies (uniform 5-40 ms), and node
keypairs are all derived from seeded RNGs, so the same seed and the same
sequence of operations reproduce the same rounds/messages exactly.

Simulation clock: ``publish``/``gossip_round``/``inject``/``resolve``
default to ``now=0.0`` so records issued at simulation time 0 are judged
against simulation time, not the wall clock.  Pass an explicit ``now``
to model expiry.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

from .keys import generate_keypair
from .node import Node
from .records import Record, is_expired, verify_record

MIN_HOP_LATENCY_MS = 5.0
MAX_HOP_LATENCY_MS = 40.0


@dataclass
class PropagationResult:
    """Outcome of :meth:`Network.publish`."""

    rounds: int
    messages: int
    reached: int  # alive nodes holding the record at the end
    alive: int  # alive nodes in total
    converged: bool  # every alive node holds the record
    sim_time_ms: float  # rounds x mean per-hop latency actually drawn


@dataclass
class ResolveResult:
    """Outcome of a successful :meth:`Network.resolve`."""

    record: Record
    hops: int  # 0 for a local-store hit
    latency_ms: float  # sum of drawn per-hop latencies (0 when local)
    queried: int  # nodes whose store was checked, including the asker


class Network:
    """A simulated mesh of ``size`` nodes.

    Node ids are ``"node-0"`` .. ``"node-<size-1>"``.  Topology: a ring
    (each node linked to its two neighbours) plus ``extra_links`` random
    extra peers per node, links undirected, all chosen with a seeded RNG.
    Each node gossips to ``fanout`` random alive peers per round.
    """

    def __init__(
        self,
        size: int,
        seed: int = 0,
        fanout: int = 3,
        extra_links: int = 2,
    ) -> None:
        if size < 1:
            raise ValueError("size must be at least 1")
        if fanout < 1:
            raise ValueError("fanout must be at least 1")
        if extra_links < 0:
            raise ValueError("extra_links must be at least 0")
        self.size = size
        self.seed = seed
        self.fanout = fanout
        self.extra_links = extra_links
        self.rng = random.Random(seed)

        self.nodes: dict[str, Node] = {}
        for i in range(size):
            node_id = f"node-{i}"
            # Deterministic keypair per (seed, index): reproducible names
            # across runs of the same simulation.  Simulation only -- a
            # real node generates its keypair from OS randomness.
            key_seed = hashlib.sha256(
                f"meshname-sim:{seed}:{i}".encode("utf-8")
            ).digest()
            self.nodes[node_id] = Node(
                node_id, keypair=generate_keypair(seed=key_seed)
            )

        ids = self.node_ids()
        if size > 1:
            for i, node_id in enumerate(ids):
                self._link(node_id, ids[(i + 1) % size])
            for node_id in ids:
                candidates = [
                    other
                    for other in ids
                    if other != node_id and other not in self.nodes[node_id].peers
                ]
                k = min(extra_links, len(candidates))
                if k:
                    for peer_id in self.rng.sample(candidates, k):
                        self._link(node_id, peer_id)

    # -- topology / accessors ---------------------------------------------

    def _link(self, a: str, b: str) -> None:
        if a == b:
            return
        self.nodes[a].peers.add(b)
        self.nodes[b].peers.add(a)

    def node_ids(self) -> list[str]:
        return [f"node-{i}" for i in range(self.size)]

    def alive_ids(self) -> list[str]:
        return [nid for nid in self.node_ids() if self.nodes[nid].alive]

    def get_node(self, node_id: str) -> Node:
        try:
            return self.nodes[node_id]
        except KeyError:
            raise ValueError(f"unknown node id: {node_id!r}") from None

    def __len__(self) -> int:
        return self.size

    def __contains__(self, node_id: object) -> bool:
        return node_id in self.nodes

    def __getitem__(self, node_id: str) -> Node:
        return self.get_node(node_id)

    def _draw_latency(self) -> float:
        return self.rng.uniform(MIN_HOP_LATENCY_MS, MAX_HOP_LATENCY_MS)

    def _alive_peers(self, node: Node) -> list[str]:
        return sorted(pid for pid in node.peers if self.nodes[pid].alive)

    # -- publish (push gossip) ---------------------------------------------

    def publish(
        self, origin_id: str, now: float = 0.0, max_rounds: int = 100
    ) -> PropagationResult:
        """Gossip ``origin_id``'s own record until all alive nodes hold it.

        Each round, every alive holder sends the record to ``fanout``
        random alive peers (simultaneous rounds: nodes that learn the
        record in a round forward it from the next round on).  Dead nodes
        never send, receive, or count as reached.  Stops early if no
        holder has an alive peer left to inform (partitioned graph) --
        further rounds could not change anything.

        An expired own record is refreshed first (``seq`` incremented,
        re-issued at ``now``), since peers would rightly reject the
        expired copy.
        """
        origin = self.get_node(origin_id)
        alive = len(self.alive_ids())

        if origin.alive:
            record = origin.own_record(now=now)
            if is_expired(record, now):
                record = origin.set_endpoints(list(origin.endpoints), now=now)
        else:
            # A dead origin cannot publish.  If some alive node already
            # holds its record, that copy can still gossip onwards.
            record = None
            for nid in self.alive_ids():
                held = self.nodes[nid].store.get(origin.name)
                if held is not None:
                    record = held
                    break
            if record is None:
                return PropagationResult(
                    rounds=0,
                    messages=0,
                    reached=0,
                    alive=alive,
                    converged=False,
                    sim_time_ms=0.0,
                )

        def holders() -> list[str]:
            result = []
            for nid in self.alive_ids():
                held = self.nodes[nid].store.get(record.name)
                if held is not None and held.seq >= record.seq:
                    result.append(nid)
            return result

        rounds = 0
        messages = 0
        latencies: list[float] = []
        current = holders()

        while len(current) < alive and rounds < max_rounds:
            holder_set = set(current)
            # Provably stuck: no holder borders an alive non-holder.
            frontier = any(
                pid not in holder_set
                for nid in current
                for pid in self._alive_peers(self.nodes[nid])
            )
            if not frontier:
                break
            rounds += 1
            for nid in current:
                peers = self._alive_peers(self.nodes[nid])
                if not peers:
                    continue
                chosen = self.rng.sample(peers, min(self.fanout, len(peers)))
                for pid in chosen:
                    messages += 1
                    latencies.append(self._draw_latency())
                    recipient = self.nodes[pid]
                    held = recipient.store.get(record.name)
                    if held is not None and held.seq >= record.seq:
                        continue  # duplicate delivery; nothing to store
                    recipient.receive(record, now=now)
            current = holders()

        reached = len(current)
        mean_latency = sum(latencies) / len(latencies) if latencies else 0.0
        return PropagationResult(
            rounds=rounds,
            messages=messages,
            reached=reached,
            alive=alive,
            converged=alive > 0 and reached == alive,
            sim_time_ms=rounds * mean_latency,
        )

    # -- anti-entropy -------------------------------------------------------

    def gossip_round(self, now: float = 0.0) -> int:
        """One anti-entropy round for all records; returns messages sent.

        Each alive node contacts ``fanout`` random alive peers; the pair
        exchanges digests (``name -> seq``, 2 messages) and transfers, in
        both directions, exactly the records newer than the other's digest
        (1 message per record transferred).  Transfers go through
        :meth:`Node.receive`, so verify-first still applies.  Repeated
        rounds heal partitions and churn losses.
        """
        messages = 0
        for nid in self.alive_ids():
            node = self.nodes[nid]
            peers = self._alive_peers(node)
            if not peers:
                continue
            chosen = self.rng.sample(peers, min(self.fanout, len(peers)))
            for pid in chosen:
                peer = self.nodes[pid]
                if not peer.alive:
                    continue
                messages += 2  # digest exchange, one message each way
                # Compute both directions before transferring, so a record
                # just received is not echoed straight back.
                to_peer = node.store.records_newer_than(peer.store.digest())
                to_node = peer.store.records_newer_than(node.store.digest())
                for record in to_peer:
                    messages += 1
                    peer.receive(record, now=now)
                for record in to_node:
                    messages += 1
                    node.receive(record, now=now)
        return messages

    # -- resolution ---------------------------------------------------------

    def resolve(
        self,
        from_id: str,
        name: str,
        max_hops: int = 10,
        now: float = 0.0,
    ) -> ResolveResult | None:
        """Resolve ``name`` starting from ``from_id``; ``None`` if not found.

        Local store first (0 hops, 0 latency -- the common case once gossip
        has converged).  On a miss, breadth-first peer query over alive
        nodes up to ``max_hops``; dead nodes neither answer nor forward
        queries.  A node also answers for its own name even if it never
        published.  Any record found is verified before it is returned
        (and cached in the asker's store); a record that fails
        verification is ignored and the search continues.
        """
        asker = self.get_node(from_id)
        if not asker.alive or max_hops < 0:
            return None

        queried = 1  # the asker itself
        local = asker.store.get(name)
        if local is not None and verify_record(local):
            return ResolveResult(
                record=local, hops=0, latency_ms=0.0, queried=queried
            )
        if name == asker.name:
            record = asker.own_record(now=now)
            if verify_record(record):
                return ResolveResult(
                    record=record, hops=0, latency_ms=0.0, queried=queried
                )

        visited = {from_id}
        frontier = [from_id]
        latency_ms = 0.0
        for hop in range(1, max_hops + 1):
            latency_ms += self._draw_latency()
            next_frontier: list[str] = []
            for nid in frontier:
                for pid in self._alive_peers(self.nodes[nid]):
                    if pid in visited:
                        continue
                    visited.add(pid)
                    queried += 1
                    peer = self.nodes[pid]
                    record = peer.store.get(name)
                    if record is None and name == peer.name:
                        record = peer.own_record(now=now)
                    if record is not None and verify_record(record):
                        # Cache it (SPEC section 5).  Judged at simulation
                        # ``now``; expiry was already enforced when the
                        # holder accepted the record.
                        asker.receive(record, now=now)
                        return ResolveResult(
                            record=record,
                            hops=hop,
                            latency_ms=latency_ms,
                            queried=queried,
                        )
                    next_frontier.append(pid)
            if not next_frontier:
                break
            frontier = next_frontier
        return None

    # -- churn / injection ----------------------------------------------------

    def kill(self, fraction: float, seed: int | None = None) -> list[str]:
        """Mark ``fraction`` of all nodes dead; return the newly killed ids.

        The target is a fraction of the whole network (already-dead nodes
        count towards it), chosen at random among the currently alive.
        Deterministic when ``seed`` is given; otherwise draws from the
        network RNG, so a seeded network stays reproducible overall.
        """
        if not 0.0 <= fraction <= 1.0:
            raise ValueError("fraction must be between 0.0 and 1.0")
        target_dead = int(round(fraction * self.size))
        already_dead = self.size - len(self.alive_ids())
        to_kill = min(max(0, target_dead - already_dead), len(self.alive_ids()))
        if to_kill == 0:
            return []
        rng = random.Random(seed) if seed is not None else self.rng
        killed = rng.sample(self.alive_ids(), to_kill)
        for nid in killed:
            self.nodes[nid].alive = False
        return sorted(killed)

    def revive_all(self) -> None:
        """Bring every node back to life (stores and peers unchanged)."""
        for node in self.nodes.values():
            node.alive = True

    def inject(
        self,
        record: Record,
        node_id: str | None = None,
        now: float = 0.0,
    ) -> bool:
        """Deliver ``record`` to one node; return True iff it was stored.

        With no ``node_id``, a random alive node is chosen.  Delivery goes
        through :meth:`Node.receive`, so a forged record is dropped at the
        first honest node, counted in its ``dropped_forgeries``, and --
        never being stored -- cannot spread through later gossip.
        """
        if node_id is not None:
            node = self.get_node(node_id)
            if not node.alive:
                return False
        else:
            alive = self.alive_ids()
            if not alive:
                return False
            node = self.nodes[self.rng.choice(alive)]
        return node.receive(record, now=now)
