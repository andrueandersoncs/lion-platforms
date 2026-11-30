/**
 * Real in-browser `@lionlang/core@0.19.0` engine bundle powering the live
 * interactive demos on Lion Gate, Lion Dossier, Lion Fabric, and the standalone
 * client-side Ed25519 ProofEnvelope Verifier.
 */
import { run } from "@lionlang/core/evaluation/evaluate";
import { encodeWire } from "@lionlang/core/evaluation/wire";
import { LogicDatabase } from "@lionlang/core/logic/database";
import {
  createProofEnvelope,
  type EnvelopeVerification,
  generateSigningKeyPair,
  type ProofEnvelope,
  type SigningKeyPair,
  verifyProofEnvelope,
} from "@lionlang/core/logic/envelope";
import { safeStdlib } from "@lionlang/core/modules";
import { Effect } from "effect";

let cachedKeyPair: Promise<SigningKeyPair> | undefined;
const getDemoKeyPair = () => {
  cachedKeyPair ??= Effect.runPromise(generateSigningKeyPair());
  return cachedKeyPair;
};

const newDb = () => new LogicDatabase();

const runLion = async (program: unknown, db: LogicDatabase = newDb()) =>
  Effect.runPromise(run(program as never, safeStdlib, { database: db }));

// =========================================================================
// 1. LION GATE LIVE DEMO
// =========================================================================
const GATE_POLICY: unknown[] = [
  "begin",
  ["relation", "customer", ["id", "tier", "kyc_verified", "balance"], { key: ["id"] }],
  ["relation", "tier_limit", ["tier", "max_auto_refund"], { key: ["tier"] }],
  ["relation", "proposed_refund", ["req_id", "cust_id", "amount"], { key: ["req_id"] }],
  ["relation", "approved_by_human", ["req_id"]],
  ["relation", "refund_allowed", ["req_id"]],
  ["relation", "refund_denied_reason", ["req_id", "reason"]],
  [
    "fact",
    ["tier_limit", "standard", 100],
    ["tier_limit", "pro", 500],
    ["customer", "cust_alice", "pro", true, 1200],
    ["customer", "cust_bob", "standard", false, 80],
  ],
  [
    "define",
    "apply_refund",
    [
      "lambda",
      ["balance", "amount"],
      [
        "cond",
        [["number/lessThanOrEqualTo", "amount", "balance"], ["number/subtract", "balance", "amount"]],
        ["else", "balance"],
      ],
    ],
    { persist: true },
  ],
  [
    "define",
    "buggy_refund",
    ["lambda", ["balance", "amount"], ["number/subtract", "balance", "amount"]],
    { persist: true },
  ],
  [
    "rule",
    ["refund_denied_reason", "?req", "kyc_unverified"],
    ["proposed_refund", "?req", "?c", "?_"],
    ["customer", "?c", "?_", false, "?_"],
  ],
  [
    "rule",
    ["refund_denied_reason", "?req", "invalid_amount"],
    ["proposed_refund", "?req", "?_", "?amt"],
    ["number/lessThanOrEqualTo", "?amt", 0],
  ],
  [
    "rule",
    ["refund_denied_reason", "?req", "exceeds_balance"],
    ["proposed_refund", "?req", "?c", "?amt"],
    ["customer", "?c", "?_", "?_", "?bal"],
    ["number/greaterThan", "?amt", "?bal"],
  ],
  [
    "rule",
    ["refund_denied_reason", "?req", "needs_human_approval"],
    ["proposed_refund", "?req", "?c", "?amt"],
    ["customer", "?c", "?tier", true, "?_"],
    ["tier_limit", "?tier", "?cap"],
    ["number/greaterThan", "?amt", "?cap"],
    ["not", ["approved_by_human", "?req"]],
  ],
  [
    "rule",
    ["refund_allowed", "?req"],
    ["proposed_refund", "?req", "?c", "?amt"],
    ["customer", "?c", "?_", true, "?bal"],
    ["number/greaterThan", "?amt", 0],
    ["number/lessThanOrEqualTo", "?amt", "?bal"],
    ["not", ["refund_denied_reason", "?req", "?_"]],
  ],
];

export interface GateEvalResult {
  readonly allowed: boolean;
  readonly deniedReasons: string[];
  readonly envelope: ProofEnvelope;
  readonly latencyMs: number;
  readonly verified: boolean;
}

export const demoGateEvaluate = async (opts: {
  readonly amount: number;
  readonly approvedByHuman: boolean;
  readonly customerId: "cust_alice" | "cust_bob";
  readonly reqId: string;
}): Promise<GateEvalResult> => {
  const db = newDb();
  await runLion(GATE_POLICY, db);
  const t0 = performance.now();
  const facts: unknown[] = [
    ["proposed_refund", opts.reqId, opts.customerId, opts.amount],
  ];
  if (opts.approvedByHuman) {
    facts.push(["approved_by_human", opts.reqId]);
  }
  const query = [
    "assuming",
    ["fact", ...facts],
    [
      "array/make",
      ["find", true, ["refund_allowed", opts.reqId]],
      ["find", "?r", ["refund_denied_reason", opts.reqId, "?r"]],
    ],
  ];
  const [allowedRows, reasonRows] = (await runLion(query, db)) as [
    unknown[],
    string[],
  ];

  const allowed = allowedRows.length > 0;
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-gate-demo",
      keyPair: kp,
      query,
      result: {
        allowed,
        amount: opts.amount,
        approvedByHuman: opts.approvedByHuman,
        customerId: opts.customerId,
        deniedReasons: reasonRows,
        reqId: opts.reqId,
      },
    })
  );
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  const ver = await Effect.runPromise(
    verifyProofEnvelope(envelope, kp.publicKeyJwk)
  );

  return {
    allowed,
    deniedReasons: reasonRows,
    envelope,
    latencyMs,
    verified: ver.valid,
  };
};

// Multi-domain Gate policy supporting Cloud/DB deploys & IAM escalations in addition to Payments
const GATE_MULTI_POLICY: unknown[] = [
  "begin",
  ["relation", "env_state", ["env", "freeze_active"], { key: ["env"] }],
  ["relation", "proposed_deploy", ["req_id", "env", "destructive", "has_cab_ticket"], { key: ["req_id"] }],
  ["relation", "deploy_denied_reason", ["req_id", "reason"]],
  ["relation", "deploy_allowed", ["req_id"]],
  ["relation", "proposed_iam", ["req_id", "actor_role", "target_role", "has_breakglass"], { key: ["req_id"] }],
  ["relation", "iam_denied_reason", ["req_id", "reason"]],
  ["relation", "iam_allowed", ["req_id"]],
  ["fact", ["env_state", "prod", true], ["env_state", "staging", false]],
  [
    "rule",
    ["deploy_denied_reason", "?req", "prod_freeze_active"],
    ["proposed_deploy", "?req", "?env", "?_", false],
    ["env_state", "?env", true],
  ],
  [
    "rule",
    ["deploy_denied_reason", "?req", "destructive_migration_needs_cab"],
    ["proposed_deploy", "?req", "prod", true, false],
  ],
  [
    "rule",
    ["deploy_allowed", "?req"],
    ["proposed_deploy", "?req", "?_", "?_", "?_"],
    ["not", ["deploy_denied_reason", "?req", "?_"]],
  ],
  [
    "rule",
    ["iam_denied_reason", "?req", "bot_cannot_grant_owner"],
    ["proposed_iam", "?req", "support_bot", "org_owner", false],
  ],
  [
    "rule",
    ["iam_denied_reason", "?req", "missing_breakglass_ticket"],
    ["proposed_iam", "?req", "?_", "org_owner", false],
  ],
  [
    "rule",
    ["iam_allowed", "?req"],
    ["proposed_iam", "?req", "?_", "?_", "?_"],
    ["not", ["iam_denied_reason", "?req", "?_"]],
  ],
];

export const demoGateDomainEvaluate = async (opts: {
  readonly approvedByHuman: boolean;
  readonly domain: "deploy" | "iam";
  readonly reqId: string;
}): Promise<GateEvalResult> => {
  const db = newDb();
  await runLion(GATE_MULTI_POLICY, db);
  const t0 = performance.now();
  const query =
    opts.domain === "deploy"
      ? [
          "assuming",
          ["fact", ["proposed_deploy", opts.reqId, "prod", true, opts.approvedByHuman]],
          [
            "array/make",
            ["find", true, ["deploy_allowed", opts.reqId]],
            ["find", "?r", ["deploy_denied_reason", opts.reqId, "?r"]],
          ],
        ]
      : [
          "assuming",
          ["fact", ["proposed_iam", opts.reqId, "support_bot", "org_owner", opts.approvedByHuman]],
          [
            "array/make",
            ["find", true, ["iam_allowed", opts.reqId]],
            ["find", "?r", ["iam_denied_reason", opts.reqId, "?r"]],
          ],
        ];
  const [allowedRows, reasonRows] = (await runLion(query, db)) as [unknown[], string[]];
  const allowed = allowedRows.length > 0;
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-gate-demo",
      keyPair: kp,
      query,
      result: {
        allowed,
        approvedByHuman: opts.approvedByHuman,
        deniedReasons: reasonRows,
        domain: opts.domain,
        reqId: opts.reqId,
      },
    })
  );
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  const ver = await Effect.runPromise(verifyProofEnvelope(envelope, kp.publicKeyJwk));
  return {
    allowed,
    deniedReasons: reasonRows,
    envelope,
    latencyMs,
    verified: ver.valid,
  };
};

export const demoGateProve = async (kind: "safe" | "buggy") => {
  const db = newDb();
  await runLion(GATE_POLICY, db);
  const fnName = kind === "safe" ? "apply_refund" : "buggy_refund";
  const query = [
    "proof/prove",
    [
      "not",
      [
        "exists",
        ["?bal", "?amt"],
        [
          "and",
          ["schema/fits?", "?bal", "value/integer?"],
          ["schema/fits?", "?amt", "value/integer?"],
          ["number/greaterThanOrEqualTo", "?bal", 0],
          ["number/greaterThan", "?amt", 0],
          ["number/lessThan", [fnName, "?bal", "?amt"], 0],
        ],
      ],
    ],
  ];
  const t0 = performance.now();
  const rawResult = (await runLion(query, db)) as {
    counterexample?: unknown;
    proved: boolean;
    witness?: unknown;
  };
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-gate-demo",
      keyPair: kp,
      proof: rawResult.proved ? rawResult : undefined,
      query,
      result: { fnName, kind, proved: rawResult.proved },
    })
  );
  const ver = await Effect.runPromise(
    verifyProofEnvelope(envelope, kp.publicKeyJwk)
  );
  return {
    envelope,
    latencyMs,
    result: encodeWire(rawResult) as {
      counterexample?: unknown;
      proved: boolean;
    },
    verified: ver.valid && (ver.proofValid === null || ver.proofValid),
  };
};

// =========================================================================
// 2. LION DOSSIER LIVE DEMO
// =========================================================================
export const demoDossierCheckQuote = async (opts: {
  readonly quote: string;
  readonly sourceText: string;
  readonly value: number;
}) => {
  const t0 = performance.now();
  const check = (await runLion([
    "begin",
    ["define", "contains", ["string/includes", opts.sourceText, opts.quote]],
    ["define", "nums", ["string/numbers", opts.quote]],
    {
      extractedNumbers: "nums",
      quoteInSource: "contains",
      valueFoundInQuote: [
        "array/some?",
        "nums",
        ["lambda", ["n"], ["value/equals?", "n", opts.value]],
      ],
    },
  ])) as {
    extractedNumbers: unknown[];
    quoteInSource: boolean;
    valueFoundInQuote: boolean;
  };
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  const accepted = check.quoteInSource && check.valueFoundInQuote;
  return {
    accepted,
    extractedNumbers: encodeWire(check.extractedNumbers),
    httpStatus: accepted ? 201 : 422,
    latencyMs,
    quoteInSource: check.quoteInSource,
    reason: !check.quoteInSource
      ? "HTTP 422: Quote is not a verbatim substring of the source document."
      : !check.valueFoundInQuote
        ? `HTTP 422: Claimed number ${opts.value} does not match numbers extracted from quote (${JSON.stringify(encodeWire(check.extractedNumbers))}).`
        : "HTTP 201: Grounded claim verified verbatim + numeric match.",
    valueFoundInQuote: check.valueFoundInQuote,
  };
};

export const demoDossierBoundsAndSign = async (opts: {
  readonly cogs: number;
  readonly revenue: number;
}) => {
  const db = newDb();
  const query = [
    "proof/bounds",
    ["number/divide", ["number/subtract", "?r", "?c"], "?r"],
    [
      "and",
      ["schema/fits?", "?r", "value/number?"],
      ["schema/fits?", "?c", "value/number?"],
      ["number/greaterThanOrEqualTo", "?r", opts.revenue - 2],
      ["number/lessThanOrEqualTo", "?r", opts.revenue + 2],
      ["number/greaterThanOrEqualTo", "?c", opts.cogs - 2],
      ["number/lessThanOrEqualTo", "?c", opts.cogs + 2],
    ],
  ];
  const t0 = performance.now();
  const rawBounds = await runLion(query, db);
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-dossier-demo",
      keyPair: kp,
      proof: rawBounds,
      query,
      result: {
        cogsRange: [opts.cogs - 2, opts.cogs + 2],
        metric: "gross_margin",
        revenueRange: [opts.revenue - 2, opts.revenue + 2],
      },
    })
  );
  const verification = await Effect.runPromise(
    verifyProofEnvelope(envelope, kp.publicKeyJwk)
  );
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    bounds: encodeWire(rawBounds),
    envelope,
    latencyMs,
    verification,
  };
};

// =========================================================================
// 3. LION FABRIC LIVE DEMO
// =========================================================================
export const demoFabricStaleness = async (opts: {
  readonly artifactPath?: string;
  readonly editedContent: string;
  readonly initialContent: string;
  readonly obsLabels?: readonly [string, string];
}) => {
  const path = opts.artifactPath ?? "services/checkout.ts";
  const [q1, q2] = opts.obsLabels ?? ["pool_exhausted", "dns_timeout"];
  const t0 = performance.now();
  const db = newDb();
  const res = (await runLion(
    [
      "begin",
      ["relation", "artifact", ["path", "hash"], { key: ["path"] }],
      [
        "relation",
        "observation",
        ["id", "question", "value", "path", "observed_hash"],
        { key: ["id"] },
      ],
      ["relation", "stale_observation", ["id", "question"]],
      ["relation", "fresh_observation", ["id", "question"]],
      [
        "rule",
        ["stale_observation", "?id", "?q"],
        ["observation", "?id", "?q", "?_", "?path", "?old"],
        ["artifact", "?path", "?cur"],
        ["not", ["value/equals?", "?old", "?cur"]],
      ],
      [
        "rule",
        ["fresh_observation", "?id", "?q"],
        ["observation", "?id", "?q", "?_", "?path", "?old"],
        ["artifact", "?path", "?old"],
      ],
      ["define", "h1", ["string/sha256", opts.initialContent]],
      ["define", "h2", ["string/sha256", opts.editedContent]],
      [
        "fact",
        ["artifact", path, "h1"],
        ["observation", "obs_1", q1, true, path, "h1"],
        ["observation", "obs_2", q2, false, path, "h1"],
      ],
      ["define", "beforeFresh", ["find", "?id", ["fresh_observation", "?id", "?_"]]],
      [
        "define",
        "blastRadius",
        [
          "assuming",
          ["fact", ["artifact", path, "h2"]],
          ["find", "?id", ["stale_observation", "?id", "?_"]],
        ],
      ],
      {
        artifactPath: path,
        beforeFresh: "beforeFresh",
        editedHash: "h2",
        initialHash: "h1",
        unchanged: ["value/equals?", "h1", "h2"],
        wouldBecomeStale: "blastRadius",
      },
    ],
    db
  )) as {
    artifactPath: string;
    beforeFresh: string[];
    editedHash: string;
    initialHash: string;
    unchanged: boolean;
    wouldBecomeStale: string[];
  };
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return { ...res, latencyMs };
};

// =========================================================================
// 4. HARDWARE PROGRAM LIVE DEMO (TOLERANCE BOUNDS + SPEC HASH + ED25519)
// =========================================================================
export const demoHardwareVerify = async (opts: {
  readonly batteryKg: number;
  readonly busKg: number;
  readonly massLimitKg: number;
  readonly payloadKg: number;
  readonly specAtTest: string;
  readonly specCurrent: string;
  readonly toleranceKg: number;
}) => {
  const t0 = performance.now();
  const db = newDb();
  const tol = opts.toleranceKg;
  const qBounds = [
    "proof/bounds",
    ["number/add", "?bus", ["number/add", "?payload", "?battery"]],
    [
      "and",
      ["schema/fits?", "?bus", "value/number?"],
      ["schema/fits?", "?payload", "value/number?"],
      ["schema/fits?", "?battery", "value/number?"],
      ["number/greaterThanOrEqualTo", "?bus", Math.round((opts.busKg - tol) * 10)],
      ["number/lessThanOrEqualTo", "?bus", Math.round((opts.busKg + tol) * 10)],
      ["number/greaterThanOrEqualTo", "?payload", Math.round((opts.payloadKg - tol) * 10)],
      ["number/lessThanOrEqualTo", "?payload", Math.round((opts.payloadKg + tol) * 10)],
      ["number/greaterThanOrEqualTo", "?battery", Math.round((opts.batteryKg - tol) * 10)],
      ["number/lessThanOrEqualTo", "?battery", Math.round((opts.batteryKg + tol) * 10)],
    ],
  ];
  const rawBounds = (await runLion(qBounds, db)) as { max: number; min: number };
  const staleTests = (await runLion(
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
      ["define", "h_old", ["string/sha256", opts.specAtTest]],
      ["define", "h_cur", ["string/sha256", opts.specCurrent]],
      ["fact", ["spec", "thermal_spec", "h_cur"], ["test_run", "thermal_vib_01", "thermal_spec", "h_old", "pass"]],
      ["find", "?tid", ["stale_test", "?tid"]],
    ],
    db
  )) as string[];

  const nominalKg = Math.round((opts.busKg + opts.payloadKg + opts.batteryKg) * 10) / 10;
  const minKg = Number(encodeWire(rawBounds.min)) / 10;
  const maxKg = Number(encodeWire(rawBounds.max)) / 10;
  const nominalOk = nominalKg <= opts.massLimitKg;
  const envelopeOk = maxKg <= opts.massLimitKg;
  const testFresh = staleTests.length === 0;
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-hardware-demo",
      keyPair: kp,
      proof: rawBounds,
      query: qBounds,
      result: { envelopeOk, maxKg, minKg, nominalKg, testFresh },
    })
  );
  const ver = await Effect.runPromise(verifyProofEnvelope(envelope, kp.publicKeyJwk));
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    bounds: encodeWire(rawBounds),
    envelope,
    envelopeOk,
    latencyMs,
    maxKg,
    minKg,
    nominalKg,
    nominalOk,
    staleTests,
    testFresh,
    verified: ver.valid && ver.proofValid === true,
  };
};

// =========================================================================
// 5. DEEP AGENT WORK QUEUE LIVE DEMO (UNLIMITED DEPTH + CYCLES + ASSUMING)
// =========================================================================
export const demoWorkQueueVerify = async (opts: {
  readonly depth: number;
  readonly injectCycle: boolean;
  readonly rootBlocked: boolean;
}) => {
  const t0 = performance.now();
  const db = newDb();
  const facts: unknown[] = [];
  for (let i = 0; i <= opts.depth; i++) {
    facts.push(["issue", `task_${i}`, "open"]);
    if (i > 0) facts.push(["child_of", `task_${i}`, `task_${i - 1}`]);
  }
  if (opts.rootBlocked) {
    facts.push(["issue", "sec_review", "open"]);
    facts.push(["blocked_by", "task_0", "sec_review"]);
  }
  if (opts.injectCycle) {
    facts.push(["issue", "api_schema", "open"], ["issue", "sdk_gen", "open"]);
    facts.push(
      ["blocked_by", `task_${opts.depth}`, "api_schema"],
      ["blocked_by", "api_schema", "sdk_gen"],
      ["blocked_by", "sdk_gen", `task_${opts.depth}`]
    );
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
      ["rule", ["open_ancestor", "?i", "?a"], ["child_of", "?i", "?a"], ["issue", "?a", "open"]],
      ["rule", ["open_ancestor", "?i", "?a"], ["child_of", "?i", "?p"], ["issue", "?p", "open"], ["open_ancestor", "?p", "?a"]],
      ["rule", ["blocked", "?i"], ["blocked_by", "?i", "?b"], ["issue", "?b", "open"]],
      ["rule", ["blocked", "?i"], ["open_ancestor", "?i", "?a"], ["blocked_by", "?a", "?b"], ["issue", "?b", "open"]],
      ["rule", ["ready", "?i"], ["issue", "?i", "open"], ["not", ["blocked", "?i"]]],
      ["fact", ...facts],
      {
        cycles: ["find", "?cyc", ["graph/cycles", "blocked_by", "?_", "?cyc"]],
        leafReady: ["find", true, ["ready", `task_${opts.depth}`]],
        unblockedIfSecClosed: opts.rootBlocked
          ? ["assuming", ["fact", ["issue", "sec_review", "closed"]], ["find", "?i", ["ready", "?i"]]]
          : [],
      },
    ],
    db
  )) as { cycles: string[][]; leafReady: unknown[]; unblockedIfSecClosed: string[] };

  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    bounded8HopWouldMiss: opts.rootBlocked && opts.depth > 8,
    cycles: res.cycles,
    depth: opts.depth,
    latencyMs,
    leafId: `task_${opts.depth}`,
    leafReady: res.leafReady.length > 0,
    unblockedCountIfSecClosed: res.unblockedIfSecClosed.length,
  };
};

// =========================================================================
// 6. v0.25 SMT PROMO LOOPHOLE & MILP CAP OPTIMIZER + SAT DEADLOCK PROVER
// =========================================================================
export const demoPromoSmtOptimize = async (opts: {
  readonly cogsUsd: number;
  readonly creditUsd: number;
  readonly stackedDiscountPct: number;
}) => {
  const t0 = performance.now();
  const db = newDb();
  const keepPct = 100 - opts.stackedDiscountPct;
  const smtRes = (await runLion(
    [
      "proof/smt",
      [
        "quote",
        [
          "and",
          [">=", "price", 100],
          ["<=", "price", 5000],
          ["=", "net100", ["-", ["*", keepPct, "price"], opts.creditUsd * 100]],
          ["<", "net100", opts.cogsUsd * 100],
        ],
      ],
    ],
    db
  )) as { model?: Record<string, unknown>; satisfiable: boolean };

  const optQuery = [
    "proof/optimize",
    "max",
    "?d",
    [
      "and",
      ["schema/fits?", "?d", "value/integer?"],
      ["number/greaterThanOrEqualTo", "?d", 0],
      ["number/lessThanOrEqualTo", "?d", 100],
      [
        "number/greaterThanOrEqualTo",
        ["number/subtract", ["number/subtract", 100, "?d"], opts.creditUsd],
        opts.cogsUsd,
      ],
    ],
  ];
  const optRes = (await runLion(optQuery, db)) as { optimal: number; status: string };
  const kp = await getDemoKeyPair();
  const envelope = await Effect.runPromise(
    createProofEnvelope({
      database: db,
      issuer: "lion-gate-v025-demo",
      keyPair: kp,
      proof: optRes,
      query: optQuery,
      result: {
        loopholeFound: smtRes.satisfiable,
        maxSafeDiscountPct: encodeWire(optRes.optimal),
      },
    })
  );
  const ver = await Effect.runPromise(verifyProofEnvelope(envelope, kp.publicKeyJwk));
  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    envelope,
    latencyMs,
    loopholeFound: smtRes.satisfiable,
    loopholeWitness: encodeWire(smtRes.model),
    maxSafeDiscountPct: Number(encodeWire(optRes.optimal)),
    verified: ver.valid && ver.proofValid === true,
  };
};

// =========================================================================
// 7. STANDALONE CLIENT-SIDE PROOF ENVELOPE VERIFIER
// =========================================================================
export const demoVerifyEnvelopeJson = async (
  rawJson: string
): Promise<EnvelopeVerification> => {
  const envelope = JSON.parse(rawJson) as ProofEnvelope;
  return Effect.runPromise(verifyProofEnvelope(envelope, envelope.publicKeyJwk));
};

declare global {
  interface Window {
    LionDemos?: {
      demoDossierBoundsAndSign: typeof demoDossierBoundsAndSign;
      demoDossierCheckQuote: typeof demoDossierCheckQuote;
      demoFabricStaleness: typeof demoFabricStaleness;
      demoGateDomainEvaluate: typeof demoGateDomainEvaluate;
      demoGateEvaluate: typeof demoGateEvaluate;
      demoGateProve: typeof demoGateProve;
      demoHardwareVerify: typeof demoHardwareVerify;
      demoPromoSmtOptimize: typeof demoPromoSmtOptimize;
      demoVerifyEnvelopeJson: typeof demoVerifyEnvelopeJson;
      demoWorkQueueVerify: typeof demoWorkQueueVerify;
    };
  }
}

if (typeof window !== "undefined") {
  window.LionDemos = {
    demoDossierBoundsAndSign,
    demoDossierCheckQuote,
    demoFabricStaleness,
    demoGateDomainEvaluate,
    demoGateEvaluate,
    demoGateProve,
    demoHardwareVerify,
    demoPromoSmtOptimize,
    demoVerifyEnvelopeJson,
    demoWorkQueueVerify,
  };
}
