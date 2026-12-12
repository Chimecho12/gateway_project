// 시험용 fetch 흉내와 고정 자료. 고정 자료는 로컬 스택에서 받은 실제 응답(원문 없음)이다.
import { vi } from "vitest";
import { setToken } from "../shared/auth";
import actions from "./fixtures/actions.json";
import approvals from "./fixtures/approvals.json";
import conditions from "./fixtures/conditions.json";
import delivery from "./fixtures/delivery.json";
import dlpScope from "./fixtures/dlp_scope.json";
import dpAttachment from "./fixtures/dp_attachment.json";
import dpBaseline from "./fixtures/dp_baseline.json";
import dpLedger from "./fixtures/dp_ledger.json";
import dpProposals from "./fixtures/dp_proposals.json";
import dpRegistry from "./fixtures/dp_registry.json";
import dpSamples from "./fixtures/dp_samples.json";
import experiments from "./fixtures/experiments.json";
import flow from "./fixtures/flow.json";
import observations from "./fixtures/observations.json";
import ohttp from "./fixtures/ohttp.json";
import policy from "./fixtures/policy.json";
import policyDraft from "./fixtures/policy_draft.json";
import policyDrafts from "./fixtures/policy_drafts.json";
import policyVersions from "./fixtures/policy_versions.json";
import requests from "./fixtures/requests.json";
import rules from "./fixtures/rules.json";
import terminalDrafts from "./fixtures/terminal_drafts.json";
import terminals from "./fixtures/terminals.json";
import trace from "./fixtures/trace.json";
import verdict from "./fixtures/verdict.json";
import verdicts from "./fixtures/verdicts.json";

export const FIXTURES = {
  actions,
  approvals,
  conditions,
  delivery,
  dlpScope,
  dpAttachment,
  dpBaseline,
  dpLedger,
  dpProposals,
  dpRegistry,
  dpSamples,
  experiments,
  flow,
  observations,
  ohttp,
  policy,
  policyDraft,
  policyDrafts,
  policyVersions,
  requests,
  rules,
  terminalDrafts,
  terminals,
  trace,
  verdict,
  verdicts,
};

/** 서명 검증은 control 이 하므로 화면 시험에서는 형식만 맞는 토큰을 쓴다. */
export const TEST_TOKEN = [
  btoa(JSON.stringify({ alg: "EdDSA", typ: "JWT" })),
  btoa(JSON.stringify({ realm_access: { roles: ["n2sf-admin"] }, exp: 4102444800 })),
  "c2ln",
]
  .map((p) => p.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"))
  .join(".");

export function login(): void {
  setToken(TEST_TOKEN);
}

export interface Call {
  method: string;
  path: string;
  body: unknown;
}

type Handler = (path: string, method: string) => { status?: number; body: unknown; contentType?: string } | undefined;

/** 경로별 고정 응답을 돌려주는 fetch. 돌려받은 calls 로 어떤 API 를 불렀는지 본다. */
export function mockFetch(extra?: Handler): Call[] {
  const calls: Call[] = [];
  const routes: Record<string, unknown> = {
    "/v1/pathmon/flow": flow,
    "/v1/pathmon/ohttp": ohttp,
    "/v1/pathmon/delivery": delivery,
    "/v1/pathmon/rules": rules,
    "/v1/pathmon/actions": actions,
    "/v1/pathmon/conditions": conditions,
    "/v1/approvals": approvals,
    "/v1/policy": policy,
    "/admin/policy": policy,
    "/admin/policy/drafts": policyDrafts,
    [`/admin/policy/drafts/${policyDraft.draft.draft_id}`]: policyDraft,
    "/admin/policy/versions": policyVersions,
    "/admin/dlp-scope": dlpScope,
    "/v1/experiments": experiments,
    "/v1/terminals": terminals,
    "/admin/terminal-drafts": terminalDrafts,
    "/admin/dp-audit/samples": dpSamples,
    "/admin/dp-audit/registry": dpRegistry,
    "/admin/dp-audit/baseline": dpBaseline,
    "/admin/dp-audit/ledger": dpLedger,
    "/admin/dp-audit/proposals": dpProposals,
    [`/v1/pathmon/requests/${trace.request_ref}`]: trace,
    [`/v1/verdicts/${verdict.request_ref}`]: verdict,
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "http://ui.test");
      const method = init?.method ?? "GET";
      const path = url.pathname;
      calls.push({ method, path: path + url.search, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      const custom = extra?.(path + url.search, method);
      let status = 200;
      let body: unknown;
      let contentType = "application/json";
      if (custom) {
        status = custom.status ?? 200;
        body = custom.body;
        contentType = custom.contentType ?? contentType;
      } else if (path in routes) {
        body = routes[path];
      } else if (path === "/v1/pathmon/requests") {
        body = requests;
      } else if (path === "/v1/verdicts") {
        body = verdicts;
      } else if (path === "/v1/observations") {
        body = observations;
      } else {
        status = 404;
        body = { error: "not_found" };
      }
      const text = typeof body === "string" ? body : JSON.stringify(body);
      return new Response(text, { status, headers: { "content-type": contentType } });
    }),
  );
  return calls;
}
