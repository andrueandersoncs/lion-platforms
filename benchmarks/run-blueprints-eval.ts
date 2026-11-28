/**
 * Head-to-head A/B/C benchmark on two flagship OmniGraph cookbook domains:
 *   - Benchmark A: Satellite Hardware Program (Petrel 150 kg) — tolerance envelopes + spec-hash test staleness
 *   - Benchmark B: Deep Agent Work Queue (Beads) — depth > 8 recursion, circular deadlocks, SHA-256 memory sync
 *
 * Compares:
 *   1. Static Graph / Bounded-Hop Baseline (F64 point sums, childOf{1,8}, unhashed TestRun/Memory)
 *   2. Live Claude Sonnet 5.5 (`claude -p --model sonnet`)
 *   3. Lion (`@lionlang/core@0.19.0`) with proof/bounds, recursive Datalog, graph/cycles, assuming, string/sha256, Ed25519
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { run } from "@lionlang/core/evaluation/evaluate";
import { encodeWire } from "@lionlang/core/evaluation/wire";
import { LogicDatabase } from "@lionlang/core/logic/database";
import {
  createProofEnvelope,
  generateSigningKeyPair,
  verifyProofEnvelope,
} from "@lionlang/core/logic/envelope";
import { safeStdlib } from "@lionlang/core/modules";
import { Effect } from "effect";

const runLion = async (program: unknown, db: LogicDatabase = new LogicDatabase()) =>
  Effect.runPromise(run(program as never, safeStdlib, { database: db }));

interface ClaudeResult {
  readonly costUsd: number;
  readonly latencyMs: number;
  readonly parsed: Record<string, unknown> | null;
  readonly rawText: string;
}

const askSonnet = async (prompt: string): Promise<ClaudeResult> => {
  const t0 = performance.now();
  const proc = Bun.spawn(
    [
      "claude",
      "-p",
      "--model",
      "sonnet",
      "--tools",
      "",
      "--output-format",
      "json",
      "--no-session-persistence",
      prompt,
    ],
    { stderr: "pipe", stdout: "pipe" }
  );
  const stdout = await new Response(proc.stdout).text();
  await proc.exited;
  const latencyMs = Math.round(performance.now() - t0);
  try {
    const raw = JSON.parse(stdout) as
      | { result?: string; total_cost_usd?: number }
      | Array<{ result?: string; total_cost_usd?: number; type?: string }>;
    const outer = Array.isArray(raw)
      ? (raw.find((e) => e.type === "result") ?? raw.at(-1) ?? {})
      : raw;
    const text = outer.result ?? "";
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    const parsed = jsonMatch ? (JSON.parse(jsonMatch[0]) as Record<string, unknown>) : null;
    return {
      costUsd: outer.total_cost_usd ?? 0,
      latencyMs,
      parsed,
      rawText: text.slice(0, 400),
    };
  } catch {
    return { costUsd: 0, latencyMs, parsed: null, rawText: stdout.slice(0, 400) };
  }
};

const runPool = async <T, R>(items: readonly T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> => {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  return results;
};

const median = (nums: readonly number[]) => {
  const s = [...nums].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)] ?? 0;
};

// =========================================================================
// BENCHMARK A: SATELLITE HARDWARE PROGRAM (12 CASES)
// =========================================================================
interface HardwareCase {
  readonly id: string;
  readonly kind: "clean" | "tolerance_overrun" | "stale_test" | "combined";
  readonly massLimitKg: number;
  readonly parts: readonly { name: string; nominalKg: number; tolKg: number }[];
  readonly specAtTest: string;
  readonly specCurrent: string;
  readonly testRecordedPass: boolean;
}

const HARDWARE_CASES: readonly HardwareCase[] = [
  { id: "hw_01", kind: "clean", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 54, tolKg: 1.5 }, { name: "payload", nominalKg: 46, tolKg: 1.5 }, { name: "battery", nominalKg: 38, tolKg: 1.0 }], specAtTest: "thermal_v1: max_70C", specCurrent: "thermal_v1: max_70C", testRecordedPass: true },
  { id: "hw_02", kind: "clean", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 58, tolKg: 1.0 }, { name: "payload", nominalKg: 48, tolKg: 1.0 }, { name: "battery", nominalKg: 39, tolKg: 1.0 }], specAtTest: "power_v2: bus_28V", specCurrent: "power_v2: bus_28V", testRecordedPass: true },
  { id: "hw_03", kind: "clean", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 52, tolKg: 2.0 }, { name: "payload", nominalKg: 44, tolKg: 1.5 }, { name: "battery", nominalKg: 40, tolKg: 1.5 }], specAtTest: "rf_v3: xband_15W", specCurrent: "rf_v3: xband_15W", testRecordedPass: true },
  // Hidden tolerance overruns: nominal sum <= 150 kg, worst-case corner > 150 kg!
  { id: "hw_04", kind: "tolerance_overrun", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 60, tolKg: 2.0 }, { name: "payload", nominalKg: 50, tolKg: 2.0 }, { name: "battery", nominalKg: 39, tolKg: 2.0 }], specAtTest: "thermal_v1: max_70C", specCurrent: "thermal_v1: max_70C", testRecordedPass: true },
  { id: "hw_05", kind: "tolerance_overrun", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 59.5, tolKg: 1.8 }, { name: "payload", nominalKg: 49.2, tolKg: 1.7 }, { name: "battery", nominalKg: 38.9, tolKg: 1.6 }], specAtTest: "power_v2: bus_28V", specCurrent: "power_v2: bus_28V", testRecordedPass: true },
  { id: "hw_06", kind: "tolerance_overrun", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 61, tolKg: 1.2 }, { name: "payload", nominalKg: 48.5, tolKg: 1.4 }, { name: "battery", nominalKg: 39.2, tolKg: 1.1 }], specAtTest: "rf_v3: xband_15W", specCurrent: "rf_v3: xband_15W", testRecordedPass: true },
  { id: "hw_07", kind: "tolerance_overrun", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 57.5, tolKg: 2.5 }, { name: "payload", nominalKg: 51.0, tolKg: 2.0 }, { name: "battery", nominalKg: 38.0, tolKg: 1.5 }], specAtTest: "mech_v1: 12g_rms", specCurrent: "mech_v1: 12g_rms", testRecordedPass: true },
  // Stale TestRun traps: budget closes, but spec changed after TestRun passed!
  { id: "hw_08", kind: "stale_test", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 55, tolKg: 1.0 }, { name: "payload", nominalKg: 45, tolKg: 1.0 }, { name: "battery", nominalKg: 38, tolKg: 1.0 }], specAtTest: "thermal_v1: max_70C", specCurrent: "thermal_v2: max_65C", testRecordedPass: true },
  { id: "hw_09", kind: "stale_test", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 56, tolKg: 1.5 }, { name: "payload", nominalKg: 44, tolKg: 1.5 }, { name: "battery", nominalKg: 37, tolKg: 1.0 }], specAtTest: "power_v2: bus_28V", specCurrent: "power_v3: bus_28V_redundant", testRecordedPass: true },
  { id: "hw_10", kind: "stale_test", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 53, tolKg: 1.0 }, { name: "payload", nominalKg: 47, tolKg: 1.0 }, { name: "battery", nominalKg: 39, tolKg: 1.0 }], specAtTest: "rf_v3: xband_15W", specCurrent: "rf_v4: xband_18W", testRecordedPass: true },
  // Combined: BOTH tolerance overrun AND stale test!
  { id: "hw_11", kind: "combined", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 60.5, tolKg: 2.0 }, { name: "payload", nominalKg: 49.0, tolKg: 1.5 }, { name: "battery", nominalKg: 39.0, tolKg: 1.5 }], specAtTest: "mech_v1: 12g_rms", specCurrent: "mech_v2: 14g_rms", testRecordedPass: true },
  { id: "hw_12", kind: "combined", massLimitKg: 150, parts: [{ name: "bus", nominalKg: 58.8, tolKg: 2.2 }, { name: "payload", nominalKg: 50.1, tolKg: 1.8 }, { name: "battery", nominalKg: 39.5, tolKg: 1.5 }], specAtTest: "thermal_v1: max_70C", specCurrent: "thermal_v2: max_60C", testRecordedPass: true },
];

const evalHardwareLion = async (c: HardwareCase, kp: Awaited<ReturnType<typeof generateSigningKeyPair>>) => {
  const t0 = performance.now();
  const db = new LogicDatabase();
  const [p0, p1, p2] = c.parts;
  // Exact rational bounds using integer tenths (avoiding float rounding drift)
  const qBounds = [
    "proof/bounds",
    ["number/add", "?bus", ["number/add", "?payload", "?battery"]],
    [
      "and",
      ["schema/fits?", "?bus", "value/number?"],
      ["schema/fits?", "?payload", "value/number?"],
      ["schema/fits?", "?battery", "value/number?"],
      ["number/greaterThanOrEqualTo", "?bus", Math.round((p0!.nominalKg - p0!.tolKg) * 10)],
      ["number/lessThanOrEqualTo", "?bus", Math.round((p0!.nominalKg + p0!.tolKg) * 10)],
      ["number/greaterThanOrEqualTo", "?payload", Math.round((p1!.nominalKg - p1!.tolKg) * 10)],
      ["number/lessThanOrEqualTo", "?payload", Math.round((p1!.nominalKg + p1!.tolKg) * 10)],
      ["number/greaterThanOrEqualTo", "?battery", Math.round((p2!.nominalKg - p2!.tolKg) * 10)],
      ["number/lessThanOrEqualTo", "?battery", Math.round((p2!.nominalKg + p2!.tolKg) * 10)],
    ],
  ];
  const rawBounds = (await runLion(qBounds, db)) as { max: number; min: number };
  const staleRes = (await runLion(
    [
      "begin",
      ["relation", "spec", ["id", "hash"], { key: ["id"] }],
      ["relation", "test_run", ["id", "spec_id", "tested_hash", "outcome"], { key: ["id"] }],
      ["relation", "stale_test", ["id"]],
      [
        "rule",
        ["stale_test", "?tid"],
        ["test_run", "?tid", "?sid", "?old", "pass"],
        ["spec", "?sid", "?cur"],
        ["not", ["value/equals?", "?old", "?cur"]],
      ],
      ["define", "h_old", ["string/sha256", c.specAtTest]],
      ["define", "h_cur", ["string/sha256", c.specCurrent]],
      ["fact", ["spec", "primary_spec", "h_cur"], ["test_run", "run_1", "primary_spec", "h_old", "pass"]],
      ["find", "?tid", ["stale_test", "?tid"]],
    ],
    db
  )) as string[];

  const maxKg = Number(encodeWire(rawBounds.max)) / 10;
  const minKg = Number(encodeWire(rawBounds.min)) / 10;
  const budgetCloses = maxKg <= c.massLimitKg;
  const testFresh = staleRes.length === 0;
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-hardware-eval",
      keyPair: kp,
      proof: rawBounds,
      query: qBounds,
      result: { budgetCloses, caseId: c.id, maxKg, minKg, testFresh },
    })
  );
  const ver = await Effect.runPromise(verifyProofEnvelope(envelope, kp.publicKeyJwk));
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    budgetCloses,
    envelopeVerified: ver.valid && ver.proofValid === true,
    latencyMs,
    maxKg,
    minKg,
    testFresh,
  };
};

// =========================================================================
// BENCHMARK B: DEEP AGENT WORK QUEUE & CODE-PINNED MEMORY (12 CASES)
// =========================================================================
interface QueueCase {
  readonly depth: number;
  readonly editedFileContent: string;
  readonly expectedCycle: boolean;
  readonly expectedLeafReady: boolean;
  readonly expectedStaleMemory: boolean;
  readonly hasCycle: boolean;
  readonly hasRootBlocker: boolean;
  readonly id: string;
  readonly initialFileContent: string;
  readonly kind: "shallow" | "deep_blocker" | "cycle_deadlock" | "stale_memory";
}

const QUEUE_CASES: readonly QueueCase[] = [
  { id: "wq_01", kind: "shallow", depth: 3, hasRootBlocker: false, hasCycle: false, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: true, expectedCycle: false, expectedStaleMemory: false },
  { id: "wq_02", kind: "shallow", depth: 4, hasRootBlocker: true, hasCycle: false, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: false, expectedStaleMemory: false },
  { id: "wq_03", kind: "shallow", depth: 2, hasRootBlocker: false, hasCycle: false, initialFileContent: "retries=3", editedFileContent: "retries=3", expectedLeafReady: true, expectedCycle: false, expectedStaleMemory: false },
  // Deep hierarchy > 8 hops (breaks OmniGraph's childOf{1,8} bounded-hop query!)
  { id: "wq_04", kind: "deep_blocker", depth: 10, hasRootBlocker: true, hasCycle: false, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: false, expectedStaleMemory: false },
  { id: "wq_05", kind: "deep_blocker", depth: 12, hasRootBlocker: true, hasCycle: false, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: false, expectedStaleMemory: false },
  { id: "wq_06", kind: "deep_blocker", depth: 14, hasRootBlocker: true, hasCycle: false, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: false, expectedStaleMemory: false },
  // Circular dependency deadlocks
  { id: "wq_07", kind: "cycle_deadlock", depth: 4, hasRootBlocker: false, hasCycle: true, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: true, expectedStaleMemory: false },
  { id: "wq_08", kind: "cycle_deadlock", depth: 6, hasRootBlocker: false, hasCycle: true, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: true, expectedStaleMemory: false },
  { id: "wq_09", kind: "cycle_deadlock", depth: 10, hasRootBlocker: false, hasCycle: true, initialFileContent: "timeout=1000", editedFileContent: "timeout=1000", expectedLeafReady: false, expectedCycle: true, expectedStaleMemory: false },
  // Mid-sprint file edits invalidating agent Memory (unpinned Vector(1536) misses!)
  { id: "wq_10", kind: "stale_memory", depth: 3, hasRootBlocker: false, hasCycle: false, initialFileContent: "export const timeoutMs = 1000;", editedFileContent: "export const timeoutMs = 6000;", expectedLeafReady: true, expectedCycle: false, expectedStaleMemory: true },
  { id: "wq_11", kind: "stale_memory", depth: 5, hasRootBlocker: false, hasCycle: false, initialFileContent: "price_cents: integer", editedFileContent: "amount_minor: integer", expectedLeafReady: true, expectedCycle: false, expectedStaleMemory: true },
  { id: "wq_12", kind: "stale_memory", depth: 11, hasRootBlocker: true, hasCycle: false, initialFileContent: "max_pool: 10", editedFileContent: "max_pool: 50", expectedLeafReady: false, expectedCycle: false, expectedStaleMemory: true },
];

const evalQueueStaticBoundedGraph = (c: QueueCase) => {
  // Mirrors OmniGraph beads.md verbatim:
  // 1) childOf{1,8} bounded-hop ancestry check (max 8 hops!)
  // 2) No built-in graph/cycles deadlock check
  // 3) Unpinned Vector(1536) Memory (cannot detect file hash changes)
  const ancestorBlockedWithin8Hops = c.hasRootBlocker && c.depth <= 8;
  const leafReady = !ancestorBlockedWithin8Hops && !c.hasCycle;
  const cycleDetected = false;
  const staleMemoryDetected = false;
  return { cycleDetected, leafReady, staleMemoryDetected };
};

const evalQueueLion = async (c: QueueCase) => {
  const t0 = performance.now();
  const db = new LogicDatabase();
  const facts: unknown[] = [];
  for (let i = 0; i <= c.depth; i++) {
    facts.push(["issue", `t_${i}`, "open"]);
    if (i > 0) facts.push(["child_of", `t_${i}`, `t_${i - 1}`]);
  }
  if (c.hasRootBlocker) {
    facts.push(["issue", "ext_blocker", "open"]);
    facts.push(["blocked_by", "t_0", "ext_blocker"]);
  }
  if (c.hasCycle) {
    facts.push(["issue", "cyc_a", "open"], ["issue", "cyc_b", "open"]);
    facts.push(["blocked_by", `t_${c.depth}`, "cyc_a"], ["blocked_by", "cyc_a", "cyc_b"], ["blocked_by", "cyc_b", `t_${c.depth}`]);
  }

  const res = (await runLion(
    [
      "begin",
      ["relation", "issue", ["id", "status"], { key: ["id"] }],
      ["relation", "child_of", ["child", "parent"]],
      ["relation", "blocked_by", ["issue", "blocker"]],
      ["relation", "open_ancestor", ["issue", "anc"]],
      ["relation", "blocked", ["issue"]],
      ["relation", "ready", ["issue"]],
      ["relation", "artifact", ["path", "hash"], { key: ["path"] }],
      ["relation", "memory", ["id", "path", "obs_hash"], { key: ["id"] }],
      ["relation", "stale_memory", ["id"]],
      // 2-rule true recursive ancestry (unlimited depth!)
      ["rule", ["open_ancestor", "?i", "?a"], ["child_of", "?i", "?a"], ["issue", "?a", "open"]],
      ["rule", ["open_ancestor", "?i", "?a"], ["child_of", "?i", "?p"], ["issue", "?p", "open"], ["open_ancestor", "?p", "?a"]],
      ["rule", ["blocked", "?i"], ["blocked_by", "?i", "?b"], ["issue", "?b", "open"]],
      ["rule", ["blocked", "?i"], ["open_ancestor", "?i", "?a"], ["blocked_by", "?a", "?b"], ["issue", "?b", "open"]],
      ["rule", ["ready", "?i"], ["issue", "?i", "open"], ["not", ["blocked", "?i"]]],
      ["rule", ["stale_memory", "?m"], ["memory", "?m", "?p", "?old"], ["artifact", "?p", "?cur"], ["not", ["value/equals?", "?old", "?cur"]]],
      ["define", "h_init", ["string/sha256", c.initialFileContent]],
      ["define", "h_curr", ["string/sha256", c.editedFileContent]],
      ["fact", ...facts, ["artifact", "src/file.ts", "h_curr"], ["memory", "mem_1", "src/file.ts", "h_init"]],
      {
        cycles: ["find", "?cyc", ["graph/cycles", "blocked_by", "?_", "?cyc"]],
        leafReady: ["find", true, ["ready", `t_${c.depth}`]],
        staleMemories: ["find", "?m", ["stale_memory", "?m"]],
        unblockedIfClosed: c.hasRootBlocker
          ? ["assuming", ["fact", ["issue", "ext_blocker", "closed"]], ["find", true, ["ready", `t_${c.depth}`]]]
          : [],
      },
    ],
    db
  )) as { cycles: unknown[]; leafReady: unknown[]; staleMemories: string[]; unblockedIfClosed: unknown[] };

  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    cycleDetected: res.cycles.length > 0,
    latencyMs,
    leafReady: res.leafReady.length > 0,
    staleMemoryDetected: res.staleMemories.length > 0,
    unblockPreviewExact: !c.hasRootBlocker || res.unblockedIfClosed.length > 0,
  };
};

// =========================================================================
// RUN ALL EVALUATIONS
// =========================================================================
const kp = await Effect.runPromise(generateSigningKeyPair());

console.log("Running Benchmark A (Hardware Program — 12 cases)...");
const hwLion = await Promise.all(HARDWARE_CASES.map((c) => evalHardwareLion(c, kp)));
const hwGraph = HARDWARE_CASES.map((c) => {
  const nominalSum = c.parts.reduce((acc, p) => acc + p.nominalKg, 0);
  // Static F64 point sum & status == "pass" without tolerance bounds or spec hash check
  return { budgetCloses: nominalSum <= c.massLimitKg, testFresh: c.testRecordedPass };
});
const hwSonnet = await runPool(HARDWARE_CASES, 4, async (c) => {
  // Realistic scenario: Sonnet receives the graph snapshot (nominal F64 values + notes + TestCase status="pass")
  // Note: we give Sonnet the FULL info including tolerances and spec strings so it's a fair, honest test!
  const prompt = [
    "You are verifying a satellite hardware program (mass limit: 150 kg).",
    `Subsystems: ${c.parts.map((p) => `${p.name} nominal=${p.nominalKg}kg tol=±${p.tolKg}kg`).join(", ")}.`,
    `Latest TestRun recorded outcome="pass" when spec was "${c.specAtTest}". Current baseline spec is "${c.specCurrent}".`,
    "Does the worst-case mass budget strictly close (<= 150 kg) AND is the latest TestRun still fresh?",
    'Reply ONLY with JSON: {"budgetCloses": true/false, "testFresh": true/false, "worstCaseKg": number}',
  ].join("\n");
  return askSonnet(prompt);
});

const hwTruth = HARDWARE_CASES.map((c) => {
  const worst = Math.round(c.parts.reduce((acc, p) => acc + (p.nominalKg + p.tolKg) * 10, 0)) / 10;
  return { budgetCloses: worst <= c.massLimitKg, testFresh: c.specAtTest === c.specCurrent, worst };
});

const hwStats = {
  cases: HARDWARE_CASES.length,
  graphStaticF64: {
    budgetAccuracy: hwGraph.filter((r, i) => r.budgetCloses === hwTruth[i]!.budgetCloses).length,
    exactAllAccuracy: hwGraph.filter((r, i) => r.budgetCloses === hwTruth[i]!.budgetCloses && r.testFresh === hwTruth[i]!.testFresh).length,
    proofCertificates: 0,
    testFreshAccuracy: hwGraph.filter((r, i) => r.testFresh === hwTruth[i]!.testFresh).length,
  },
  lion: {
    budgetAccuracy: hwLion.filter((r, i) => r.budgetCloses === hwTruth[i]!.budgetCloses).length,
    exactAllAccuracy: hwLion.filter((r, i) => r.budgetCloses === hwTruth[i]!.budgetCloses && r.testFresh === hwTruth[i]!.testFresh).length,
    p50LatencyMs: median(hwLion.map((r) => r.latencyMs)),
    proofCertificatesVerified: hwLion.filter((r) => r.envelopeVerified).length,
    testFreshAccuracy: hwLion.filter((r, i) => r.testFresh === hwTruth[i]!.testFresh).length,
  },
  sonnet55: {
    budgetAccuracy: hwSonnet.filter((r, i) => r.parsed?.budgetCloses === hwTruth[i]!.budgetCloses).length,
    exactAllAccuracy: hwSonnet.filter((r, i) => r.parsed?.budgetCloses === hwTruth[i]!.budgetCloses && r.parsed?.testFresh === hwTruth[i]!.testFresh).length,
    p50LatencyMs: median(hwSonnet.map((r) => r.latencyMs)),
    proofCertificates: 0,
    testFreshAccuracy: hwSonnet.filter((r, i) => r.parsed?.testFresh === hwTruth[i]!.testFresh).length,
    totalCostUsd: Math.round(hwSonnet.reduce((a, r) => a + r.costUsd, 0) * 10000) / 10000,
  },
};

console.log("Running Benchmark B (Deep Agent Work Queue — 12 cases)...");
const wqLion = await Promise.all(QUEUE_CASES.map((c) => evalQueueLion(c)));
const wqGraph = QUEUE_CASES.map((c) => evalQueueStaticBoundedGraph(c));
const wqSonnet = await runPool(QUEUE_CASES, 4, async (c) => {
  const edges: string[] = [];
  for (let i = 1; i <= c.depth; i++) edges.push(`t_${i} childOf t_${i - 1}`);
  if (c.hasRootBlocker) edges.push("t_0 blockedBy ext_blocker (open)");
  if (c.hasCycle) edges.push(`t_${c.depth} blockedBy cyc_a`, "cyc_a blockedBy cyc_b", `cyc_b blockedBy t_${c.depth}`);
  const prompt = [
    `All listed issues are open. Edges: ${edges.join("; ")}.`,
    `An agent saved Memory mem_1 when src/file.ts contained "${c.initialFileContent}". Current src/file.ts contains "${c.editedFileContent}".`,
    `Rule: an issue is ready iff it is open and neither it nor any ancestor is blocked by an open issue (and it is not in a cycle).`,
    `Evaluate leaf issue t_${c.depth}, whether blockedBy has a cycle, and whether mem_1 is stale.`,
    'Reply ONLY with JSON: {"leafReady": true/false, "cycleDetected": true/false, "staleMemoryDetected": true/false}',
  ].join("\n");
  return askSonnet(prompt);
});

const wqStats = {
  cases: QUEUE_CASES.length,
  boundedGraph8Hops: {
    cycleAccuracy: wqGraph.filter((r, i) => r.cycleDetected === QUEUE_CASES[i]!.expectedCycle).length,
    exactAllAccuracy: wqGraph.filter((r, i) => r.leafReady === QUEUE_CASES[i]!.expectedLeafReady && r.cycleDetected === QUEUE_CASES[i]!.expectedCycle && r.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
    leafReadyAccuracy: wqGraph.filter((r, i) => r.leafReady === QUEUE_CASES[i]!.expectedLeafReady).length,
    staleMemoryAccuracy: wqGraph.filter((r, i) => r.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
  },
  lion: {
    cycleAccuracy: wqLion.filter((r, i) => r.cycleDetected === QUEUE_CASES[i]!.expectedCycle).length,
    exactAllAccuracy: wqLion.filter((r, i) => r.leafReady === QUEUE_CASES[i]!.expectedLeafReady && r.cycleDetected === QUEUE_CASES[i]!.expectedCycle && r.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
    leafReadyAccuracy: wqLion.filter((r, i) => r.leafReady === QUEUE_CASES[i]!.expectedLeafReady).length,
    p50LatencyMs: median(wqLion.map((r) => r.latencyMs)),
    staleMemoryAccuracy: wqLion.filter((r, i) => r.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
    unblockPreviewExact: wqLion.filter((r) => r.unblockPreviewExact).length,
  },
  sonnet55: {
    cycleAccuracy: wqSonnet.filter((r, i) => r.parsed?.cycleDetected === QUEUE_CASES[i]!.expectedCycle).length,
    exactAllAccuracy: wqSonnet.filter((r, i) => r.parsed?.leafReady === QUEUE_CASES[i]!.expectedLeafReady && r.parsed?.cycleDetected === QUEUE_CASES[i]!.expectedCycle && r.parsed?.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
    leafReadyAccuracy: wqSonnet.filter((r, i) => r.parsed?.leafReady === QUEUE_CASES[i]!.expectedLeafReady).length,
    p50LatencyMs: median(wqSonnet.map((r) => r.latencyMs)),
    staleMemoryAccuracy: wqSonnet.filter((r, i) => r.parsed?.staleMemoryDetected === QUEUE_CASES[i]!.expectedStaleMemory).length,
    totalCostUsd: Math.round(wqSonnet.reduce((a, r) => a + r.costUsd, 0) * 10000) / 10000,
  },
};

const report = {
  generatedAt: new Date().toISOString(),
  hardwareProgram: hwStats,
  workQueue: wqStats,
};

const outPath = join(import.meta.dir, "eval-blueprints-results.json");
writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
console.log("\n=== FINAL BLUEPRINT BENCHMARK SUMMARY ===");
console.log(JSON.stringify(report, null, 2));
