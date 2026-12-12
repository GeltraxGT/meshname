"""Slice B tests: node behaviour, gossip convergence, churn, forgery.

Run with: python -m unittest tests.test_gossip
"""

from __future__ import annotations

import unittest

from meshname.keys import generate_keypair, mesh_name
from meshname.network import Network
from meshname.node import Node
from meshname.records import Record, create_record, verify_record


def forged_record() -> Record:
    """A record whose endpoints were tampered with after signing."""
    attacker = generate_keypair(seed=b"\x07" * 32)
    legit = create_record(attacker, ["mesh://attacker"], seq=1, now=0.0)
    data = legit.to_dict()
    data["endpoints"] = ["mesh://evil.example"]
    forged = Record.from_dict(data)
    assert not verify_record(forged)
    return forged


class NodeTests(unittest.TestCase):
    def test_own_record_stable_and_set_endpoints_increments_seq(self):
        node = Node("node-x", endpoints=["mesh://a"])
        first = node.own_record(now=0.0)
        self.assertEqual(first.seq, 1)
        self.assertEqual(first.name, mesh_name(node.keypair.public))
        self.assertEqual(node.name, first.name)
        # Repeated calls return the same record, no seq churn.
        self.assertEqual(node.own_record(now=0.0), first)
        self.assertIs(node.store.get(first.name), first)

        second = node.set_endpoints(["mesh://b"], now=0.0)
        self.assertEqual(second.seq, 2)
        self.assertEqual(node.seq, 2)
        self.assertEqual(second.endpoints, ["mesh://b"])
        self.assertEqual(node.own_record(now=0.0), second)
        self.assertEqual(node.store.get(first.name).seq, 2)
        self.assertTrue(verify_record(second))

    def test_receive_stores_legit_and_counts_forgery(self):
        node = Node("node-x")
        other = Node("node-y", endpoints=["mesh://y"])
        record = other.own_record(now=0.0)

        self.assertTrue(node.receive(record, now=0.0))
        self.assertIs(node.store.get(record.name), record)
        # Identical duplicate is a no-op, not a forgery.
        self.assertFalse(node.receive(record, now=0.0))
        self.assertEqual(node.dropped_forgeries, 0)

        forged = forged_record()
        self.assertFalse(node.receive(forged, now=0.0))
        self.assertEqual(node.dropped_forgeries, 1)
        self.assertIsNone(node.store.get(forged.name))

    def test_receive_expired_is_refused_but_not_a_forgery(self):
        node = Node("node-x")
        keypair = generate_keypair(seed=b"\x09" * 32)
        stale = create_record(keypair, ["mesh://old"], seq=1, ttl=10, now=0.0)
        self.assertFalse(node.receive(stale, now=100.0))
        self.assertEqual(node.dropped_forgeries, 0)
        self.assertIsNone(node.store.get(stale.name))


class GossipConvergenceTests(unittest.TestCase):
    def test_publish_converges_at_sizes_10_50_100(self):
        for size in (10, 50, 100):
            with self.subTest(size=size):
                net = Network(size, seed=42)
                result = net.publish("node-0", now=0.0)
                self.assertTrue(result.converged)
                self.assertEqual(result.reached, size)
                self.assertEqual(result.alive, size)
                self.assertGreaterEqual(result.rounds, 1)
                self.assertGreater(result.messages, 0)
                self.assertGreater(result.sim_time_ms, 0.0)
                name = net.nodes["node-0"].name
                for node in net.nodes.values():
                    held = node.store.get(name)
                    self.assertIsNotNone(held)
                    self.assertTrue(verify_record(held))

    def test_determinism_same_seed_same_propagation(self):
        first_net = Network(50, seed=123)
        second_net = Network(50, seed=123)
        # Same topology and same (simulation-derived) identities.
        for node_id in first_net.node_ids():
            self.assertEqual(
                first_net.nodes[node_id].peers,
                second_net.nodes[node_id].peers,
            )
            self.assertEqual(
                first_net.nodes[node_id].name,
                second_net.nodes[node_id].name,
            )
        first = first_net.publish("node-0", now=0.0)
        second = second_net.publish("node-0", now=0.0)
        self.assertEqual(first.rounds, second.rounds)
        self.assertEqual(first.messages, second.messages)
        self.assertEqual(first.sim_time_ms, second.sim_time_ms)
        self.assertTrue(first.converged)


class ForgeryTests(unittest.TestCase):
    def test_forged_record_injected_does_not_spread(self):
        net = Network(30, seed=7)
        forged = forged_record()

        self.assertFalse(net.inject(forged, node_id="node-5", now=0.0))
        self.assertGreaterEqual(net.nodes["node-5"].dropped_forgeries, 1)
        # Random-target injection is dropped too.
        self.assertFalse(net.inject(forged, now=0.0))

        for _ in range(5):
            net.gossip_round(now=0.0)
        for node in net.nodes.values():
            self.assertIsNone(node.store.get(forged.name))


class ResolutionTests(unittest.TestCase):
    def test_resolution_local_zero_hops_and_remote_positive_hops(self):
        net = Network(30, seed=11)
        origin = net.nodes["node-0"]
        record = origin.own_record(now=0.0)

        # Asker is the owner: local, 0 hops.
        local = net.resolve("node-0", record.name)
        self.assertIsNotNone(local)
        self.assertEqual(local.hops, 0)
        self.assertEqual(local.latency_ms, 0.0)
        self.assertEqual(local.record.name, record.name)

        # A node that never received the record must query peers.
        asker_id = "node-29"
        self.assertIsNone(net.nodes[asker_id].store.get(record.name))
        remote = net.resolve(asker_id, record.name)
        self.assertIsNotNone(remote)
        self.assertGreater(remote.hops, 0)
        self.assertGreaterEqual(remote.queried, 2)
        self.assertTrue(verify_record(remote.record))
        self.assertEqual(remote.record.endpoints, record.endpoints)
        # Per-hop latency is uniform 5-40 ms.
        self.assertGreaterEqual(remote.latency_ms, 5.0 * remote.hops)
        self.assertLessEqual(remote.latency_ms, 40.0 * remote.hops)

        # The answer was cached: resolving again is a local hit.
        cached = net.resolve(asker_id, record.name)
        self.assertIsNotNone(cached)
        self.assertEqual(cached.hops, 0)

    def test_resolution_unknown_name_returns_none(self):
        net = Network(10, seed=3)
        stranger = generate_keypair(seed=b"\x05" * 32)
        self.assertIsNone(net.resolve("node-0", mesh_name(stranger.public)))

    def test_resolution_after_30_percent_churn_with_gossip_healing(self):
        net = Network(50, seed=42)
        origin = net.nodes["node-0"]
        published = net.publish("node-0", now=0.0)
        self.assertTrue(published.converged)

        killed = net.kill(0.3, seed=99)
        self.assertEqual(len(killed), 15)
        self.assertEqual(len(net.alive_ids()), 35)
        self.assertTrue(origin.alive)  # seed chosen so the owner survives

        # Owner moves after the churn: only it holds seq 2.  Anti-entropy
        # gossip must heal the surviving graph so resolution finds the
        # new endpoints, not the pre-churn copy.
        updated = origin.set_endpoints(["mesh://moved"], now=0.0)
        self.assertEqual(updated.seq, published_record_seq(net) + 1)
        for _ in range(50):
            if all(
                (net.nodes[nid].store.get(updated.name) is not None)
                and net.nodes[nid].store.get(updated.name).seq == updated.seq
                for nid in net.alive_ids()
            ):
                break
            net.gossip_round(now=0.0)
        for nid in net.alive_ids():
            held = net.nodes[nid].store.get(updated.name)
            self.assertIsNotNone(held)
            self.assertEqual(held.seq, updated.seq)

        asker_id = next(nid for nid in net.alive_ids() if nid != "node-0")
        result = net.resolve(asker_id, updated.name)
        self.assertIsNotNone(result)
        self.assertEqual(result.record.endpoints, ["mesh://moved"])
        self.assertTrue(verify_record(result.record))


def published_record_seq(net: Network) -> int:
    """Seq of node-0's record as held by a peer (pre-update)."""
    name = net.nodes["node-0"].name
    for nid in net.alive_ids():
        if nid != "node-0":
            held = net.nodes[nid].store.get(name)
            if held is not None:
                return held.seq
    raise AssertionError("no peer holds node-0's record")


class ChurnTests(unittest.TestCase):
    def test_dead_nodes_do_not_forward(self):
        # Hand-built chain node-0 -- node-1 -- node-2; killing the middle
        # must stop both publish gossip and resolution queries crossing it.
        net = Network(3, seed=1, fanout=3, extra_links=0)
        for node in net.nodes.values():
            node.peers.clear()
        net.nodes["node-0"].peers.add("node-1")
        net.nodes["node-1"].peers.update({"node-0", "node-2"})
        net.nodes["node-2"].peers.add("node-1")

        target = net.nodes["node-2"].own_record(now=0.0)
        net.nodes["node-1"].alive = False

        result = net.publish("node-0", now=0.0)
        self.assertFalse(result.converged)
        self.assertEqual(result.reached, 1)  # only the origin itself
        self.assertEqual(result.alive, 2)
        self.assertIsNone(
            net.nodes["node-2"].store.get(net.nodes["node-0"].name)
        )
        # Resolution cannot route through the dead node either.
        self.assertIsNone(net.resolve("node-0", target.name))

        # Reviving the middle node restores both paths.
        net.revive_all()
        healed = net.publish("node-0", now=0.0)
        self.assertTrue(healed.converged)
        self.assertEqual(healed.reached, 3)
        resolved = net.resolve("node-0", target.name)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.hops, 2)

    def test_dead_origin_cannot_publish(self):
        net = Network(10, seed=5)
        net.nodes["node-0"].alive = False
        result = net.publish("node-0", now=0.0)
        self.assertFalse(result.converged)
        self.assertEqual(result.reached, 0)
        self.assertEqual(result.messages, 0)

    def test_kill_fraction_and_revive_all(self):
        net = Network(10, seed=5)
        killed = net.kill(0.3, seed=5)
        self.assertEqual(len(killed), 3)
        self.assertEqual(len(net.alive_ids()), 7)
        for node_id in killed:
            self.assertFalse(net.nodes[node_id].alive)
        # Same seed, same victims.
        twin = Network(10, seed=5)
        self.assertEqual(twin.kill(0.3, seed=5), killed)
        net.revive_all()
        self.assertEqual(len(net.alive_ids()), 10)


if __name__ == "__main__":
    unittest.main()
