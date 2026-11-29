// Assembly labels (fragmentTags / compartment / sessionId) on the flat
// check-boundary and check-access wires — Python parity
// (python/tests/test_assembly_labels.py). Unset = byte-identical body; set =
// verbatim top-level `fragment_tags` / `compartment` / `session_id`; shapes the
// server refuses are refused locally with a coded AegisValidationError and
// nothing is sent. House pattern (client.test.ts): override globalThis.fetch,
// restore afterEach.

import { afterEach, describe, expect, it } from "vitest";

import { AegisClient, FRAGMENT_TAGS_MAX } from "../src/client.js";
import { AegisValidationError } from "../src/errors.js";

const origFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = origFetch;
});

const CODE = "aegis.boundary.assemblyFieldInvalid";

const VIEW = {
  source: "CORE",
  outcome: "PROTECTED",
  purpose_label: "p",
  allowed_fields: ["name"],
  withheld_fields: [],
  reason_code: "minimum_disclosure",
  reason_label: "Minimum disclosure",
  evidence_available: true,
  evidence: null,
};

function client(): AegisClient {
  return new AegisClient({ baseUrl: "https://localhost:8443/api/v1", token: "t" });
}

function record(respond: unknown): { raw: string[]; last: () => Record<string, unknown> } {
  const raw: string[] = [];
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    raw.push(String(init?.body));
    return new Response(JSON.stringify(respond), { status: 200 });
  }) as unknown as typeof fetch;
  return { raw, last: () => JSON.parse(raw[raw.length - 1]) as Record<string, unknown> };
}

async function refusal(p: Promise<unknown>): Promise<AegisValidationError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(AegisValidationError);
    return e as AegisValidationError;
  }
  throw new Error("expected a refusal");
}

describe("unset labels leave the body byte-identical", () => {
  it("checkBoundary", async () => {
    const rec = record(VIEW);
    await client().checkBoundary({
      purpose: "p",
      scope: ["name"],
      destination: "https://x.example/a",
      action: "read",
    });
    expect(rec.raw).toEqual([
      '{"purpose":"p","scope":["name"],"destination":"https://x.example/a","action":"read"}',
    ]);
  });

  it("checkAccess (with and without an empty labels object)", async () => {
    const rec = record({ allowed: true });
    await client().checkAccess("p", ["name"]);
    await client().checkAccess("p", ["name"], "shielded_call", {});
    const golden = '{"purpose":"p","tool_name":"shielded_call","scope":"name"}';
    expect(rec.raw).toEqual([golden, golden]);
  });
});

describe("set labels go out verbatim, top-level", () => {
  it.each([
    { fragmentTags: ["comp:acc_A", "tier:T2"], compartment: "acc_A", sessionId: "S1" },
    { fragmentTags: ["tier:T0"], compartment: "public", sessionId: "S2" },
    { compartment: "acc_B", sessionId: "S1" },
    { fragmentTags: ["tier:T2"], sessionId: "S3" },
    { fragmentTags: ["sensitive:pii", "brain:local_model", "x_y:A.b-9_"] },
    { fragmentTags: [] },
    { fragmentTags: ["comp:" + "a".repeat(64)], sessionId: "s".repeat(128) },
  ])("checkBoundary %j", async (labels) => {
    const rec = record(VIEW);
    await client().checkBoundary({ purpose: "p", scope: ["name"], ...labels });
    const sent = rec.last();
    expect(sent.fragment_tags).toEqual(labels.fragmentTags);
    expect(sent.compartment).toEqual(labels.compartment);
    expect(sent.session_id).toEqual(labels.sessionId);
    for (const camel of ["fragmentTags", "sessionId"]) expect(camel in sent).toBe(false);
  });

  it("checkAccess", async () => {
    const rec = record({ allowed: true });
    await client().checkAccess("p", ["name"], "shielded_call", {
      fragmentTags: ["comp:acc_A", "tier:T2"],
      compartment: "acc_A",
      sessionId: "S1",
    });
    expect(rec.last()).toEqual({
      purpose: "p",
      tool_name: "shielded_call",
      scope: "name",
      fragment_tags: ["comp:acc_A", "tier:T2"],
      compartment: "acc_A",
      session_id: "S1",
    });
  });

  it("accepts exactly the maximum number of tags", async () => {
    const rec = record(VIEW);
    const tags = Array.from({ length: FRAGMENT_TAGS_MAX }, (_, i) => `comp:acc_${i}`);
    await client().checkBoundary({ purpose: "p", scope: [], fragmentTags: tags });
    expect(rec.last().fragment_tags).toEqual(tags);
  });
});

describe("malformed labels are refused before the wire", () => {
  const BAD_TAGS: unknown[] = [
    "comp",
    ":acc_A",
    "comp:",
    "Comp:acc_A",
    "tier-x:T2",
    "comp:acc A",
    "comp:acc:A",
    "comp:acc/A",
    "comp:" + "a".repeat(65),
    "comp:acc_A\n",
    "comp:\u00e4cc",
    "held:anything",
    "advisory:anything",
    "",
    1,
    null,
  ];

  it.each(BAD_TAGS)("tag %j", async (bad) => {
    const rec = record(VIEW);
    const err = await refusal(
      client().checkBoundary({
        purpose: "p",
        scope: [],
        fragmentTags: ["tier:T1", bad] as unknown as string[],
      }),
    );
    expect(err.code).toBe(CODE);
    expect(err.message).toContain("fragmentTags[1]");
    expect(rec.raw).toEqual([]);
  });

  it("a bare string is not an array of tags", async () => {
    const rec = record(VIEW);
    const err = await refusal(
      client().checkBoundary({
        purpose: "p",
        scope: [],
        fragmentTags: "comp:acc_A" as unknown as string[],
      }),
    );
    expect(err.code).toBe(CODE);
    expect(rec.raw).toEqual([]);
  });

  it("more than the maximum number of tags", async () => {
    const rec = record(VIEW);
    const tags = Array.from({ length: FRAGMENT_TAGS_MAX + 1 }, (_, i) => `comp:acc_${i}`);
    const err = await refusal(client().checkBoundary({ purpose: "p", scope: [], fragmentTags: tags }));
    expect(err.code).toBe(CODE);
    expect(err.message).toContain(String(FRAGMENT_TAGS_MAX + 1));
    expect(rec.raw).toEqual([]);
  });

  it("compartment without sessionId", async () => {
    const rec = record(VIEW);
    const err = await refusal(
      client().checkBoundary({ purpose: "p", scope: [], fragmentTags: ["comp:acc_A"], compartment: "acc_A" }),
    );
    expect(err.code).toBe(CODE);
    expect(err.message).toContain("sessionId");
    expect(rec.raw).toEqual([]);
  });

  it.each(["", "acc A", "comp:acc_A", "acc/A", "a".repeat(65), "acc_A\n", "\u00e4cc", 7])(
    "compartment %j",
    async (bad) => {
      const rec = record(VIEW);
      const err = await refusal(
        client().checkBoundary({
          purpose: "p",
          scope: [],
          compartment: bad as unknown as string,
          sessionId: "S1",
        }),
      );
      expect(err.code).toBe(CODE);
      expect(rec.raw).toEqual([]);
    },
  );

  it.each(["", "s".repeat(129), "s/1", "s 1", "s1\n", "s\u00e41", 1])("sessionId %j", async (bad) => {
    const rec = record(VIEW);
    const err = await refusal(
      client().checkBoundary({ purpose: "p", scope: [], sessionId: bad as unknown as string }),
    );
    expect(err.code).toBe(CODE);
    expect(rec.raw).toEqual([]);
  });

  it("does not echo the refused value", async () => {
    record(VIEW);
    const err = await refusal(
      client().checkBoundary({ purpose: "p", scope: [], fragmentTags: ["comp:Some Customer Name"] }),
    );
    expect(`${err.message} ${err.remediation}`).not.toContain("Some Customer Name");
  });

  it("checkAccess refuses like checkBoundary", async () => {
    const rec = record({ allowed: true });
    const err = await refusal(client().checkAccess("p", [], "shielded_call", { fragmentTags: ["held:x"] }));
    expect(err.code).toBe(CODE);
    expect(err.message.startsWith("check-access:")).toBe(true);
    await refusal(client().checkAccess("p", [], "shielded_call", { compartment: "public" }));
    expect(rec.raw).toEqual([]);
  });
});
