"use strict";
/* MeshName web demo — simulation mirroring the protocol rules:
   fanout push gossip, verify-first (labelled; no real keys in the
   browser), breadth-first resolution, churn. No external resources. */

var NODE_COUNT = 60;
var FANOUT = 3;
var EXTRA_LINKS = 2;
var SEED = 42;
var ROUND_MS = 650;

var reducedMotion = window.matchMedia(
  "(prefers-reduced-motion: reduce)").matches;

/* Deterministic RNG (mulberry32) so the demo is reproducible. */
function mulberry32(seed) {
  var a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    var t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

var canvas = document.getElementById("graph");
var ctx = canvas.getContext("2d");
var els = {
  loading: document.getElementById("loading"),
  status: document.getElementById("status"),
  demoName: document.getElementById("demo-name"),
  alive: document.getElementById("stat-alive"),
  rounds: document.getElementById("stat-rounds"),
  messages: document.getElementById("stat-messages"),
  reached: document.getElementById("stat-reached"),
  hops: document.getElementById("stat-hops"),
  forgeries: document.getElementById("stat-forgeries"),
  publish: document.getElementById("btn-publish"),
  resolve: document.getElementById("btn-resolve"),
  kill: document.getElementById("btn-kill"),
  forge: document.getElementById("btn-forge"),
  reset: document.getElementById("btn-reset"),
  benchSource: document.getElementById("bench-source"),
  benchBody: document.getElementById("bench-body")
};

var state = null;
var timer = null;

function buildNetwork() {
  var rng = mulberry32(SEED);
  var nodes = [];
  var cx = canvas.width / 2;
  var cy = canvas.height / 2;
  var radius = Math.min(canvas.width, canvas.height) / 2 - 46;
  for (var i = 0; i < NODE_COUNT; i++) {
    var angle = (i / NODE_COUNT) * Math.PI * 2;
    var jitter = 0.82 + rng() * 0.3;
    nodes.push({
      id: i,
      x: cx + Math.cos(angle) * radius * jitter,
      y: cy + Math.sin(angle) * radius * jitter,
      peers: {},
      alive: true,
      holder: false
    });
  }
  function link(a, b) {
    if (a === b) return;
    nodes[a].peers[b] = true;
    nodes[b].peers[a] = true;
  }
  for (var j = 0; j < NODE_COUNT; j++) {
    link(j, (j + 1) % NODE_COUNT);
    link(j, (j + NODE_COUNT - 1) % NODE_COUNT);
    for (var k = 0; k < EXTRA_LINKS; k++) {
      link(j, Math.floor(rng() * NODE_COUNT));
    }
  }
  /* Simulated demo name: "m" + 52 base32 chars + ".mesh", same shape as
     the real self-certifying name. Labelled simulated in the page. */
  var alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  var name = "m";
  for (var n = 0; n < 52; n++) {
    name += alphabet[Math.floor(rng() * alphabet.length)];
  }
  name += ".mesh";

  return {
    rng: rng,
    nodes: nodes,
    origin: 0,
    name: name,
    rounds: 0,
    messages: 0,
    forgeries: 0,
    lastHops: null,
    path: [],
    publishing: false,
    published: false
  };
}

function aliveNodes() {
  return state.nodes.filter(function (node) { return node.alive; });
}
function holderCount() {
  return aliveNodes().filter(function (node) { return node.holder; }).length;
}

function setStatus(text) { els.status.textContent = text; }

function updateStats() {
  var alive = aliveNodes().length;
  els.alive.textContent = String(alive) + " / " + NODE_COUNT;
  els.rounds.textContent = String(state.rounds);
  els.messages.textContent = String(state.messages);
  els.reached.textContent =
    String(holderCount()) + " / " + String(alive) + " alive";
  els.hops.textContent =
    state.lastHops === null ? "–" : String(state.lastHops);
  els.forgeries.textContent = String(state.forgeries);
}

function draw() {
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  /* Links (each undirected edge once). */
  ctx.strokeStyle = "rgba(143, 161, 179, 0.28)";
  ctx.lineWidth = 1;
  state.nodes.forEach(function (node) {
    Object.keys(node.peers).forEach(function (peerId) {
      var peer = state.nodes[Number(peerId)];
      if (peer.id <= node.id) return;
      ctx.beginPath();
      ctx.moveTo(node.x, node.y);
      ctx.lineTo(peer.x, peer.y);
      ctx.stroke();
    });
  });

  /* Resolution path: thick line, not colour-only (also in stats text). */
  if (state.path.length > 1) {
    ctx.strokeStyle = "#e8edf2";
    ctx.lineWidth = 4;
    ctx.beginPath();
    state.path.forEach(function (id, index) {
      var node = state.nodes[id];
      if (index === 0) ctx.moveTo(node.x, node.y);
      else ctx.lineTo(node.x, node.y);
    });
    ctx.stroke();
  }

  /* Nodes: shape encodes state, not colour alone. */
  state.nodes.forEach(function (node) {
    if (!node.alive) {
      ctx.strokeStyle = "#c0574f";
      ctx.lineWidth = 2.5;
      var r = 7;
      ctx.beginPath();
      ctx.moveTo(node.x - r, node.y - r);
      ctx.lineTo(node.x + r, node.y + r);
      ctx.moveTo(node.x + r, node.y - r);
      ctx.lineTo(node.x - r, node.y + r);
      ctx.stroke();
      return;
    }
    if (node.holder) {
      ctx.beginPath();
      ctx.arc(node.x, node.y, 11, 0, Math.PI * 2);
      ctx.strokeStyle = "#e8edf2";
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(node.x, node.y, 7, 0, Math.PI * 2);
      ctx.fillStyle = "#4fb286";
      ctx.fill();
    } else {
      ctx.beginPath();
      ctx.arc(node.x, node.y, 6, 0, Math.PI * 2);
      ctx.strokeStyle = "#8fa1b3";
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    if (node.id === state.origin) {
      ctx.beginPath();
      ctx.arc(node.x, node.y, 15, 0, Math.PI * 2);
      ctx.strokeStyle = "#d9a441";
      ctx.lineWidth = 3;
      ctx.stroke();
    }
  });

  var origin = state.nodes[state.origin];
  ctx.fillStyle = "#d9a441";
  ctx.font = "600 14px sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("origin", origin.x, origin.y - 22);
}

function render() { draw(); updateStats(); }

/* One gossip round: every alive holder sends the record to FANOUT random
   alive peers. Verify-first: a peer stores (and later forwards) only
   after checking the signature and name/key binding — labelled here,
   since the browser demo holds no real keys. Returns new holders. */
function gossipRound() {
  var holders = aliveNodes().filter(function (node) { return node.holder; });
  var newly = [];
  holders.forEach(function (node) {
    var peers = Object.keys(node.peers)
      .map(Number)
      .filter(function (id) { return state.nodes[id].alive; });
    for (var i = 0; i < FANOUT && peers.length > 0; i++) {
      var pick = peers[Math.floor(state.rng() * peers.length)];
      state.messages += 1;
      var peer = state.nodes[pick];
      if (!peer.holder && newly.indexOf(peer) === -1) newly.push(peer);
    }
  });
  newly.forEach(function (node) { node.holder = true; });
  state.rounds += 1;
  return newly.length;
}

function converged() {
  var alive = aliveNodes();
  return alive.length > 0 && alive.every(function (n) { return n.holder; });
}

function stopTimer() {
  if (timer !== null) { window.clearInterval(timer); timer = null; }
  state.publishing = false;
  els.publish.disabled = false;
}

function publish() {
  if (state.publishing) return;
  state.path = [];
  var origin = state.nodes[state.origin];
  if (!state.published) {
    if (!origin.alive) {
      setStatus("Origin is dead — Reset, or publish before killing nodes. " +
        "Once any holder survives, the record can still spread.");
      return;
    }
    origin.holder = true;
    state.published = true;
  }
  if (converged()) {
    setStatus("Already converged: every alive node holds the record (" +
      holderCount() + "/" + aliveNodes().length + "). Resolve is a " +
      "local-store hit (0 hops).");
    render();
    return;
  }
  if (reducedMotion) {
    var guard = 0;
    while (!converged() && guard < 100) { gossipRound(); guard += 1; }
    setStatus("Published. Gossip converged in " + state.rounds +
      " rounds, " + state.messages + " messages; reached " +
      holderCount() + "/" + aliveNodes().length +
      " alive nodes. (Reduced motion: shown instantly.)");
    render();
    return;
  }
  state.publishing = true;
  els.publish.disabled = true;
  setStatus("Publishing: fanout push gossip, verify-first at every node…");
  render();
  timer = window.setInterval(function () {
    var gained = gossipRound();
    render();
    if (converged() || gained === 0) {
      stopTimer();
      setStatus("Gossip " + (converged() ? "converged" : "stalled") +
        " after " + state.rounds + " rounds, " + state.messages +
        " messages; reached " + holderCount() + "/" +
        aliveNodes().length + " alive nodes.");
      render();
    } else {
      setStatus("Round " + state.rounds + ": reached " + holderCount() +
        "/" + aliveNodes().length + " alive nodes (" + state.messages +
        " messages so far).");
    }
  }, ROUND_MS);
}

/* Breadth-first peer query from a random alive node to the nearest
   holder; local store first (0 hops). */
function resolve() {
  var alive = aliveNodes();
  if (alive.length === 0) {
    setStatus("Resolve failed: no alive nodes.");
    return;
  }
  if (!state.published) {
    setStatus("Nothing published yet — press Publish first, then Resolve.");
    return;
  }
  var start = alive[Math.floor(state.rng() * alive.length)];
  if (start.holder) {
    state.path = [start.id];
    state.lastHops = 0;
    setStatus("Resolved from node " + start.id +
      ": local store hit, 0 hops. Record verified before use.");
    render();
    return;
  }
  var visited = {};
  var queue = [[start.id]];
  visited[start.id] = true;
  var found = null;
  while (queue.length > 0 && !found) {
    var path = queue.shift();
    var node = state.nodes[path[path.length - 1]];
    var peers = Object.keys(node.peers).map(Number);
    for (var i = 0; i < peers.length; i++) {
      var peer = state.nodes[peers[i]];
      if (!peer.alive || visited[peer.id]) continue;
      var next = path.concat(peer.id);
      if (peer.holder) { found = next; break; }
      visited[peer.id] = true;
      queue.push(next);
    }
  }
  if (found) {
    state.path = found;
    state.lastHops = found.length - 1;
    setStatus("Resolved from node " + start.id + " in " + state.lastHops +
      " hop(s) via node(s) " + found.join(" → ") +
      ". Record verified before use.");
  } else {
    state.path = [start.id];
    state.lastHops = null;
    setStatus("Resolve failed from node " + start.id +
      ": no alive holder reachable (partition or all holders dead).");
  }
  render();
}

function killThirtyPercent() {
  var alive = aliveNodes();
  if (alive.length === 0) {
    setStatus("No alive nodes left to kill. Reset to start over.");
    return;
  }
  var count = Math.max(1, Math.round(alive.length * 0.3));
  var shuffled = alive.slice();
  for (var i = shuffled.length - 1; i > 0; i--) {
    var j = Math.floor(state.rng() * (i + 1));
    var tmp = shuffled[i]; shuffled[i] = shuffled[j]; shuffled[j] = tmp;
  }
  shuffled.slice(0, count).forEach(function (node) { node.alive = false; });
  state.path = [];
  setStatus("Killed " + count + " nodes. " + aliveNodes().length +
    " alive, " + holderCount() + " of them hold the record. " +
    "There is no central server to lose — try Resolve.");
  render();
}

function injectForged() {
  var alive = aliveNodes();
  if (alive.length === 0) {
    setStatus("No alive node to inject into. Reset to start over.");
    return;
  }
  var target = alive[Math.floor(state.rng() * alive.length)];
  state.forgeries += 1;
  setStatus("Forged record injected at node " + target.id +
    " and dropped there: verify-first checks the signature and " +
    "name/key binding before storing or forwarding, so it cannot spread.");
  render();
}

function reset() {
  stopTimer();
  state = buildNetwork();
  els.demoName.textContent = state.name;
  els.demoName.title = state.name;
  setStatus("Ready. " + NODE_COUNT + " nodes, none hold the record yet. " +
    "Press Publish to start gossip.");
  render();
}

/* Benchmark table: measured JSON if present, else a clearly-labelled
   embedded sample (illustrative values, not measurements). */
var FALLBACK_ROWS = [
  { size: 10, churn: 0.0, propagation_rounds: 3, propagation_messages: 42,
    resolve_hops: 0, resolve_latency_ms: 0, resolve_success_rate: 1.0,
    dns_latency_ms: 25.0, dns_success_rate: 1.0 },
  { size: 100, churn: 0.3, propagation_rounds: 6, propagation_messages: 900,
    resolve_hops: 0, resolve_latency_ms: 0, resolve_success_rate: 1.0,
    dns_latency_ms: 25.0, dns_success_rate: 0.7 },
  { size: 250, churn: 0.5, propagation_rounds: 7, propagation_messages: 2400,
    resolve_hops: 0, resolve_latency_ms: 0, resolve_success_rate: 0.98,
    dns_latency_ms: 25.0, dns_success_rate: 0.5 }
];

function fmt(value, digits) {
  var num = Number(value);
  return isFinite(num) ? num.toFixed(digits) : "–";
}

function renderBenchmark(rows, sourceLabel) {
  els.benchSource.textContent = sourceLabel;
  els.benchBody.innerHTML = "";
  rows.forEach(function (row) {
    var tr = document.createElement("tr");
    [String(row.size), fmt(row.churn, 2), fmt(row.propagation_rounds, 2),
     fmt(row.propagation_messages, 1), fmt(row.resolve_hops, 3),
     fmt(row.resolve_latency_ms, 2), fmt(row.resolve_success_rate, 4),
     fmt(row.dns_latency_ms, 2), fmt(row.dns_success_rate, 4)
    ].forEach(function (text) {
      var td = document.createElement("td");
      td.textContent = text;
      tr.appendChild(td);
    });
    els.benchBody.appendChild(tr);
  });
}

function loadBenchmark() {
  if (!window.fetch) {
    renderBenchmark(FALLBACK_ROWS,
      "Embedded sample (illustrative, not measured) — fetch unavailable.");
    return;
  }
  fetch("benchmark.json")
    .then(function (response) {
      if (!response.ok) throw new Error("not present");
      return response.json();
    })
    .then(function (data) {
      if (!data || !Array.isArray(data.rows) || data.rows.length === 0) {
        throw new Error("no rows");
      }
      renderBenchmark(data.rows,
        "Measured simulation results from benchmark.json " +
        "(generated by the Python benchmark; DNS columns are a model).");
    })
    .catch(function () {
      renderBenchmark(FALLBACK_ROWS,
        "Embedded sample (illustrative, not measured) — " +
        "benchmark.json not found. Run the Python benchmark to " +
        "generate measured rows.");
    });
}

/* Init: replace the loading state only once the graph is drawn. */
els.publish.addEventListener("click", publish);
els.resolve.addEventListener("click", resolve);
els.kill.addEventListener("click", killThirtyPercent);
els.forge.addEventListener("click", injectForged);
els.reset.addEventListener("click", reset);

state = buildNetwork();
els.demoName.textContent = state.name;
els.demoName.title = state.name;
render();
els.loading.hidden = true;
[els.publish, els.resolve, els.kill, els.forge, els.reset]
  .forEach(function (button) { button.disabled = false; });
setStatus("Ready. " + NODE_COUNT + " nodes, none hold the record yet. " +
  "Press Publish to start gossip.");
loadBenchmark();
