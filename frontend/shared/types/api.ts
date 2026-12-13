// control·pathmon 읽기 API 응답 타입. 스키마 파일이 있는 자료는 생성 타입(./generated)을 그대로 쓰고,
// 여기에는 스키마가 없는 관제·승인·관측 응답만 둔다(w2-dev-b 보고서 (다) 형식). 같은 필드를 다시 정의하지 않는다.
import type {
  AdminAuditRow,
  EmitterStats,
  EvidenceExport,
  PolicyApproval,
  PolicyBundle,
  PolicyDraft,
  TelemetryEvent,
  TerminalApproval,
  TerminalDraft,
  VerdictRecord,
} from "./generated";
import type { Provenance } from "./generated/policy_bundle";

export type { AdminAuditRow, EmitterStats, EvidenceExport, VerdictRecord, TelemetryEvent, PolicyBundle, PolicyApproval, PolicyDraft, Provenance };

export type Health = "ok" | "warn" | "bad";
export type Transport = NonNullable<TelemetryEvent["transport"]>;
export type Verdict = TelemetryEvent["verdict"];
export type Stage = TelemetryEvent["stage"];

export interface VerdictList {
  record_version: VerdictRecord["record_version"];
  count: number;
  records: VerdictRecord[];
}

type Destination = PolicyBundle["destinations"][number];
type BundleTransport = PolicyBundle["transport"];

/** 운영 중 묶음에 든 2인 승인서 요약(서명 값 뺌). 기준 판(provision)은 null */
export type ApprovalSummary = Pick<
  PolicyApproval,
  "draft_id" | "draft_hash" | "base_issue" | "base_policy_version" | "author_ref" | "approver_ref" | "approved_at" | "expires_at"
> & { key_id: string | null };

/** control 의 묶음 적재 상태(정책 묶음 상태 Rejected, NFR-AVL-03): 거부한 묶음은 적재하지 않고 이전 판을 유지한다 */
export interface PolicyLoader {
  policy_version: string;
  issue: number;
  bundle_hash: string;
  rejected: number;
  rollbacks: number;
  last_rejection: {
    at: number;
    kind: "verify" | "rollback";
    reason: string | null;
    file_sha256: string | null;
    issue: number | null;
    policy_version: string | null;
    draft_id: string | null;
  } | null;
}

/** GET /admin/policy(control, 옛 경로 /v1/policy): 서명된 정책 묶음에서 화면에 필요한 칸만, 목적지는 실효 상태와 함께 */
export interface PolicyView {
  policy_version: PolicyBundle["policy_version"];
  issue: number;
  scope_version: PolicyBundle["scope_version"];
  bundle_hash: string;
  signer_key_id: string;
  bundle_version: PolicyBundle["bundle_version"];
  /** 판 6 묶음이 묶은 범위표 내용 해시(판 4·5 는 null) */
  scope_sha256: string | null;
  approval: ApprovalSummary | null;
  loader?: PolicyLoader;
  transport: {
    mode: BundleTransport["mode"];
    relays: BundleTransport["relays"];
    key_pins: BundleTransport["key_pins"];
    padding: BundleTransport["padding"];
    unencapsulated_response: BundleTransport["unencapsulated_response"];
    /** 키 설정이 공용 게시값과 다를 때 PC08 동작(판 4 묶음은 warn) */
    key_posting: { on_mismatch: "warn" | "suspend" };
  };
  experiments: PolicyBundle["experiments"];
  auto_rules: PolicyBundle["auto_rules"];
  destinations: {
    dest_id: Destination["dest_id"];
    /** 외부용 확인서 dest_id(노드 공용 식별자, 없으면 dest_id) */
    xcert_dest_id: string;
    operator: Destination["operator"];
    grade_ceiling: Destination["grade_ceiling"];
    route: Destination["route"];
    status: "active" | "suspended" | null;
    approved_node_kids: Destination["approved_node_kids"];
    /** 승인 노드 키별 근거(GOV-REF-01). 판 4·5 묶음은 provenance 가 null */
    approved_nodes?: { kid: string; provenance: Provenance | null }[];
    approved_models: { model_id: string; file_sha256: string; deepprove_commitment?: string | null; provenance?: Provenance | null }[];
  }[];
}

/** GET /admin/policy/drafts(control): 정책 초안 목록(최근 것부터) */
export interface PolicyDraftList {
  drafts: PolicyDraft[];
  base: { issue: number; policy_version: string };
  approval_ttl_seconds: number;
}

/** 초안 내용: 묶음에서 발행 번호·승인서·서명을 뺀 것 */
export type PolicyContent = Omit<PolicyBundle, "issue" | "approval" | "sig">;

/** GET /admin/policy/drafts/{id}: 요약, 내용(승인됐으면 근거를 채운 최종 내용), 승인서(승인 전 null) */
export interface PolicyDraftDetail {
  draft: PolicyDraft;
  proposed: PolicyContent;
  approval: PolicyApproval | null;
}

/** GET /admin/policy/draft-template: 지금 적재된 판의 초안 내용(편집기 시작점) */
export interface PolicyDraftTemplate {
  base_issue: number;
  base_policy_version: string;
  proposed: PolicyContent;
}

/** GET /admin/policy/versions: control 이 적재한 판 이력(GOV-POL-02) */
export interface PolicyVersionRow {
  issue: number;
  policy_version: string | null;
  bundle_hash: string | null;
  bundle_version: string | null;
  loaded_at: number | null;
  draft_id: string | null;
  scope_version: string | null;
  scope_sha256: string | null;
  archived: boolean;
  scope_archived: boolean;
  author_ref: string | null;
  approver_ref: string | null;
}

export interface PolicyVersions {
  count: number;
  versions: PolicyVersionRow[];
}

/** GET /admin/dlp-scope: 검사 범위표 현황(FR-OPS-08). defaults_used 는 그 기본값 칸으로 판정된 건수(core 에 닿지 않으면 null) */
export interface DlpScopeView {
  scope_version: string;
  approved_by: string | null;
  scope_sha256: string;
  bundle: { policy_version: string; scope_version: string; scope_sha256: string | null };
  matches: { version: boolean; sha256: boolean | null };
  counts: { blank: number; default: number; filled: number; fixed: number; na: number };
  items: { item: string; title: string }[];
  cells: {
    item: string;
    target: string;
    status: "filled" | "default" | "fixed" | "na";
    apply: string;
    threshold: number | null;
    basis: string;
    defaults_used: number | null;
  }[];
  usage: {
    records: number;
    with_defaults: number;
    by_cell: Record<string, number>;
    by_scope_version: Record<string, number>;
    since: number | null;
    until: number | null;
  } | null;
  usage_error: string | null;
}

export interface StatBlock {
  count: number;
  verdicts: Partial<Record<Verdict, number>>;
  codes: Record<string, number>;
  last_codes: string[];
  last_ts: number | null;
  transports: Partial<Record<Transport, number>>;
  health: Health;
}

export type SegmentId = "terminal-core" | "core-egress" | "core-node_int" | "egress-relay" | "relay-node";

export interface Segment extends StatBlock {
  segment_id: SegmentId;
  from: string;
  to: string;
  protection: string;
  sees: Record<string, string>;
}

/** 릴레이 하나의 최근 창 통계(PC05 판단 근거, 원문 없음) */
export interface RelayWindow {
  window_s: number;
  samples: number;
  errors: number;
  error_rate: number | null;
  p95_ms: number | null;
  unencapsulated: number;
}

/** 흐름도의 릴레이 행: 정책의 주·예비 릴레이(운영 주체 라벨)와 정책에 없는데 관측된 릴레이(unlisted) */
export interface RelayRow extends StatBlock {
  relay_id: string;
  role: "primary" | "backup" | "unlisted";
  operator: string | null;
  primary: boolean;
  /** PC05 창 상태: bad 임계 넘음, ok 표본 있고 정상, idle 표본 없음 */
  pc05: "ok" | "bad" | "idle";
  window: RelayWindow;
}

/** GET /v1/pathmon/flow */
export interface FlowView {
  policy_version: string;
  transport_mode: BundleTransport["mode"];
  /** 운영 중 판의 주 릴레이(없거나 둘 이상이면 null) */
  primary_relay: string | null;
  segments: Segment[];
  relays: RelayRow[];
  destinations: (StatBlock & { dest_id: string; status: "active" | "suspended" | "unknown" })[];
}

/** GET /v1/pathmon/requests */
export interface RequestList {
  count: number;
  requests: {
    request_ref: string;
    last_stage: Stage;
    verdict: Verdict;
    codes: string[];
    dest_id: string | null;
    transport: TelemetryEvent["transport"];
    policy_version: string | null;
    ts: number;
  }[];
}

export interface TraceStep {
  stage: Stage;
  source: TelemetryEvent["source"];
  verdict: Verdict;
  codes: string[];
  controls: { code: string; control_id: string }[];
  transport: TelemetryEvent["transport"];
  relay_id: string | null;
  dest_id: string | null;
  key_id: number | null;
  resp_kind: TelemetryEvent["resp_kind"];
  latency_ms: number;
  policy_version: string | null;
  ts: number;
}

/** GET /v1/pathmon/requests/{request_ref} */
export interface TraceView {
  request_ref: string;
  steps: TraceStep[];
}

/** 실시간 관제 요청 한 건(pathmon /v1/live). 원문 없음: 단계별 결과·코드·경로·목적지만. */
export interface LiveRequest {
  request_ref: string;
  seq: number;
  last_stage: Stage;
  verdict: Verdict;
  codes: string[];
  dest_id: string | null;
  transport: TelemetryEvent["transport"];
  ohttp: boolean;
  policy_version: string | null;
  first_ts: number;
  ts: number;
  steps: TraceStep[];
}

/** 실시간 관제(증분 조회). since·epoch 가 맞으면 그 뒤 바뀐 요청만, 아니면 reset=true 와 최근 요청을 처음부터 준다. */
export interface LiveView {
  epoch: string;
  seq: number;
  reset: boolean;
  now: number;
  policy_version: string;
  transport_mode: BundleTransport["mode"];
  requests: LiveRequest[];
  minute: { window_s: number; requests: number; block: number; hold: number; error: number };
  destinations: {
    dest_id: string;
    status: "active" | "suspended" | "unknown";
    reason_code: string | null;
    by: "auto" | "admin" | null;
    at: number | null;
  }[];
}

/** GET /v1/pathmon/ohttp */
export interface OhttpView {
  key_id: number | null;
  kem_id: string;
  kdf_id: string;
  aead_id: string;
  suite: string;
  key_config_sha256: string | null;
  pins: { dest_id: string; key_id: number; config_sha256: string; state: "match" | "mismatch" | "unknown" }[];
  /** 공용 게시값(FR-ENC-06, PC08): 등록 때 나눈 사본과 egress 가 마지막으로 받아 쓴 키 설정 */
  posting: {
    reference_sha256: string | null;
    observed_key_id: number | null;
    observed_sha256: string | null;
    observed_ts: number | null;
    state: "match" | "split" | "unknown";
    on_mismatch: "warn" | "suspend";
  };
  /** 정책 패딩(FR-ENC-08, PC09) */
  padding: { enabled: boolean; bucket_bytes: number };
  counts: { "message/ohttp-req": number; "message/ohttp-res": number };
  unencapsulated_responses: number;
  /** 최근 1분 비캡슐 응답 수(PC05 입력) */
  unencapsulated_window: { window_s: number; count: number };
  unencapsulated_policy: BundleTransport["unencapsulated_response"] | null;
}

export interface RuleRow {
  rule_id: string;
  name: string;
  trigger: string;
  action: string;
  priority: string;
  implemented: boolean;
  state: "idle" | "triggered" | "not_implemented";
  hits: number;
  suppressed: number;
  last_ts: number | null;
  last_dest_id: string | null;
  last_code: string | null;
  last_policy_version: string | null;
}

/** GET /v1/pathmon/rules */
export interface RulesView {
  policy_version: string;
  rules: RuleRow[];
  destinations: Record<string, string>;
}

/** GET /v1/pathmon/actions: 자동 동작(닫는 방향)과 제안(여는 방향, 미적용) */
export interface ActionsView {
  auto_actions: {
    action_id: number;
    rule_id: string;
    kind: "block" | "suspend_destination" | "stop_all_sending";
    dest_id: string | null;
    reason_code: string;
    policy_version: string | null;
    ts: number;
    applied: boolean;
    applied_by?: "core" | "pathmon" | null;
    result: string;
  }[];
  proposals: ControlProposal[];
}

/** update_pin: 관측한 공개 값(키 설정 key_id·SHA-256) */
export interface PinProposalDetail {
  key_id: number;
  config_sha256: string;
}
/** switch_relay(PC05): 지금 주 릴레이 → 운영 주체가 다른 예비 릴레이 */
export interface RelayProposalDetail {
  from_relay: string;
  to_relay: string;
  to_operator: string;
}
/** hold_destination(PC07): 창 안 반입 판정 가운데 증거 위반(D-EVI·D-RPL) 비율 */
export interface HoldProposalDetail {
  window_s: number;
  samples: number;
  violations: number;
  ratio: number;
}

/** 경로 관제의 제안(여는 방향 또는 정책 변경, 자동 적용 없음. 초안 → 2인 승인 → 관리 PC 서명으로만 반영) */
export interface ControlProposal {
  proposal_id: number;
  rule_id: string;
  kind: "resume_destination" | "switch_relay" | "update_pin" | "hold_destination";
  dest_id: string | null;
  /** 릴레이 이상 제안은 판정 코드가 없을 수 있다 */
  reason_code: string | null;
  ts: number;
  requires: string;
  applied: boolean;
  /** 반영된 운영 중 정책 판(applied 일 때) */
  applied_in?: string | null;
  detail?: PinProposalDetail | RelayProposalDetail | HoldProposalDetail | null;
}

export type ConditionId = "C1" | "C2" | "C3" | "C4";
export type ConditionState = "met" | "unmet" | "partial" | "enforced" | "unknown";

/** GET /v1/pathmon/conditions: 비식별 조건판 C1~C4(FR-PTH-09, NFR-SEC-07). 라벨·건수·해시만, 원문 없음 */
export interface ConditionsView {
  board_version: "1";
  policy_version: string;
  conditions: {
    id: ConditionId;
    title: string;
    owner: string;
    basis: string;
    rule: string | null;
    state: ConditionState;
    note: string;
    detail: Record<string, unknown>;
  }[];
}

export type DropReason = keyof EmitterStats["dropped_by_reason"];
export type RejectReason = "signature" | "format" | "source" | "stale" | "replay";

/** GET /v1/pathmon/delivery: 텔레메트리 전달 상태(R2-M2). 발행기의 사유별 버림, 바로 보낸 정지 이벤트, 수신 거부 사유 */
export interface DeliveryView {
  emitters: Record<"core" | "egress", EmitterStats | null>;
  receiver: {
    rejected_by_reason: Record<RejectReason, number>;
    ledger: { live: number; persistent: boolean; fence: boolean; refused: Record<string, number> };
  };
  collector: { accepted: number; rejected: number; requests: number };
}

/** GET /v1/pathmon/alerts. PC01 은 사용자 참조값별로 창마다 한 번 발화하고 묶인 건수를 count 에 센다(R2-L6) */
export interface AlertsView {
  alerts: {
    rule_id: string;
    /** 권고 규칙(PC09)은 판정 코드가 없다 */
    code: string | null;
    dest_id: string | null;
    request_ref: string | null;
    stage: Stage;
    source: TelemetryEvent["source"];
    transport: TelemetryEvent["transport"];
    policy_version: string | null;
    ts: number;
    count: number;
    last_request_ref: string | null;
    /** PC05·PC06: 릴레이 이름(별칭을 맞춘 값) */
    relay_id?: string | null;
    /** PC05~PC07: 창 통계 등 판단 근거(원문 없음) */
    detail?: Record<string, unknown>;
  }[];
}

export interface ApprovalProposal {
  proposal_id: number;
  kind: "resume_destination";
  dest_id: string;
  status: "pending" | "approved" | "rejected";
  author_ref: string;
  approver_ref: string | null;
  policy_version: string;
  reason: string;
  created_at: number;
  decided_at: number | null;
  signature_key_id: string | null;
  status_seq: number | null;
}

export interface ApprovalHistory {
  seq: number;
  ts: number;
  kind: string;
  proposal_id?: number;
  actor_ref?: string;
  reason?: string;
  proposal?: ApprovalProposal;
  dest_id?: string;
}

/** GET /v1/approvals(control) */
export interface ApprovalsView {
  proposals: ApprovalProposal[];
  history: ApprovalHistory[];
}

export interface ObservationRecord {
  obs_version: "2";
  ts: number;
  observer: "relay" | "node";
  observer_id: string;
  endpoint: string;
  path: "ohttp" | "plain";
  src_addr: string | null;
  content_type: string | null;
  bytes: number;
  body_sha256: string;
  plaintext_visible: boolean;
  inst_fields_present: boolean;
  /** 관측 기준 2판의 기관 식별 필드 이름 */
  inst_fields: string[];
  /** 같은 요청을 관측 기준 1판으로 센 이름(이전 기준, 비교용) */
  inst_fields_prev: string[];
}

/** GET /v1/observations(control, 실험자 전용 자원) */
export interface ObservationsView {
  banner: string;
  resource: "test-observations";
  count: number;
  records: ObservationRecord[];
  summary: Record<string, Partial<Record<"records" | "plaintext_visible" | "inst_fields_present" | "path_ohttp" | "path_plain", number>>>;
}

export type Judgement = "met" | "not_met" | "precondition";

export interface WilsonResult {
  label: string;
  features: string[];
  n: number;
  correct: number;
  accuracy: number;
  ci_low: number;
  ci_high: number;
  chance: number;
  expect: string;
  criterion: string;
  verdict: Judgement;
  /** 노드가 본 기관 식별 필드(관측 기준 2판) */
  inst_fields_seen?: string[];
  /** 같은 것을 관측 기준 1판으로 센 이름(O1·O2) */
  inst_fields_seen_prev?: string[];
  /** 노드 사전 확인 통과 건수(O1·O2, "통과/보냄") */
  node_accepted?: string;
}

export interface O01Path {
  path: "plain" | "ohttp-only" | "ohttp";
  label: string;
  policy_version: string | null;
  relay: { records: number; plaintext_visible: number; content_types: string[]; bytes: number[] };
  node: {
    records: number;
    inst_fields_present: number;
    inst_fields: string[];
    inst_fields_prev_present?: number;
    inst_fields_prev?: string[];
  };
  expect: string;
  observed: string;
  verdict: Judgement;
  note: string | null;
  /** 같은 기록을 관측 기준 1판으로 센 판정(판정에는 쓰지 않는다) */
  previous?: { edition: number; fixed_at: string; verdict: Judgement };
}

export interface O01PlusRow {
  path: "plain" | "ohttp-only" | "ohttp";
  label: string;
  exposed: number;
  total: number;
  expect: string;
  verdict: Judgement;
}

export interface PathRow {
  aid: string;
  title: string;
  path2: string;
  path3: string;
  expect3: string;
  ok: boolean;
}

/** GET /v1/experiments(control, 실험자 전용 자원): testkit/observation 이 docs/observation 에 쓴 결과 */
export interface ExperimentsView {
  banner: string;
  resource: "test-experiments";
  results: {
    o01?: { generated_at: number; fixed_at?: string; criteria_edition?: number; previous_fixed_at?: string; paths: O01Path[] };
    o01plus?: { generated_at: number; candidates: number; samples: number; rows: O01PlusRow[] };
    fr_tst_05?: {
      generated_at: number;
      fixed_at: string;
      criteria_edition?: number;
      seed: number;
      institutions: number;
      per_institution: number;
      /** O1·O2 의 기관들이 함께 쓴 공용 경계 키 ID(모두 같아야 한다) */
      shared_boundary_kids?: string[];
      configs: Partial<Record<"H" | "O0" | "O1" | "O2" | "AN01", WilsonResult>>;
      later: string[];
    };
    path_comparison?: { generated_at: number; policy_version: string | null; rows: PathRow[] };
  };
}

/** GET /v1/audit(control): 관리 조작·조회 기록(FR-LOG-08, GOV-PRV-02). 행은 최근 것부터. */
export interface AuditView {
  trail: {
    trail_version: string;
    rows: number;
    legacy_rows: number;
    head: string;
    kid: string;
    broken: string | null;
    verify: { ok: boolean; reason: string | null; rows: number | null; legacy_rows: number | null; head: string | null };
  };
  count: number;
  rows: AdminAuditRow[];
}

/** 단말 상태(core 와 같은 판단). allowed 허용, unknown 미확인(보고 없음·규칙 불일치·자체 점검 실패), stale 시한 초과, isolated 격리 */
export type TerminalState = "allowed" | "unknown" | "stale" | "isolated";

/** GET /v1/terminals(control) 한 줄: 단말 상태 등록부(에이전트 보고)의 단말마다. 단말 ID 원값·인증서 지문은 없다.
 * 판 2(D5): 에이전트가 적용한 단말 정책 발행 번호·프로필·적용기와 서명 단말 정책의 항목(격리·폐기·공지). 서명 단말 정책에만
 * 있고 보고가 없는 단말도 한 줄로 오며, 그때 보고 칸은 null 이다. */
export interface TerminalRow {
  terminal_ref: string;
  ref_kid: string | null;
  state: TerminalState;
  reason: string;
  compliance: "COMPLIANT" | "NONCOMPLIANT" | "UNKNOWN";
  received_at: number;
  age_seconds: number | null;
  seq: number | null;
  self_check: "COMPLIANT" | "NONCOMPLIANT" | null;
  profile_id: string | null;
  rule_count: number | null;
  rules_match: boolean;
  agent_version: string | null;
  collector: string | null;
  os: string | null;
  applied_issue?: number | null;
  applied_profile?: "base" | "isolate" | null;
  enforcer?: "nft" | "sim" | "none" | null;
  policy_state?: "allowed" | "isolated";
  policy_action?: TerminalAction | null;
  policy_draft_id?: string | null;
  cert_revoked?: boolean;
  notice?: string | null;
  sessions_not_before?: number | null;
  pending_draft?: string | null;
}

/** 단말 고정 동작(FR-OPS-05): 허용·격리·격리 해제·세션 종료·목록 갱신·공지·인증서 폐기 */
export type TerminalAction = TerminalDraft["action"];

/** 서명 단말 정책 요약(control 이 적재한 판) */
export interface TerminalPolicyView {
  issue: number;
  issued_at: number;
  expires_at: number;
  draft_id: string | null;
  policy_hash: string;
  advisor: { threshold: number; window_seconds: number; codes: string[] };
  profiles: Record<string, { profile_id: string; rules_sha256: string }>;
  isolated: number;
  revoked: number;
  entries: number;
}

/** 격리 제안(IsolationAdvisor): core 판정 색인의 단말별 B-RSK·D-COV·B-AUT 건수가 정책 기준 이상인 단말 */
export interface TerminalSuggestion {
  terminal_ref: string;
  count: number;
  last_at: number | null;
  threshold: number;
  pending_draft: string | null;
}

/** GET /v1/terminals(control): 단말 상태 목록(IF-API-03, FR-OPS-01). settings 는 서명 정책 terminals 칸(판 7).
 * 판 2: 서명 단말 정책 요약(policy)과 격리 제안(suggestions)을 더한다. 판 1 응답에는 두 칸이 없다. */
export interface TerminalsView {
  view_version: "1" | "2";
  now: number;
  settings: {
    enforce: boolean;
    heartbeat_ttl_seconds: number;
    report_interval_seconds: number;
    profile_id: string | null;
    rules_sha256: string | null;
  };
  counts: Record<TerminalState, number>;
  terminals: TerminalRow[];
  policy?: TerminalPolicyView | null;
  suggestions?: TerminalSuggestion[];
  suggestions_error?: string | null;
  note: string;
}

/** GET /admin/terminal-drafts */
export interface TerminalDraftList {
  drafts: TerminalDraft[];
}

/** GET /admin/terminal-drafts/{id}: 요약, 승인된 최종 내용(서명 전 단말 정책 내용), 승인서 */
export interface TerminalDraftDetail {
  draft: TerminalDraft;
  final: Record<string, unknown> | null;
  approval: TerminalApproval | null;
}

// 사후 표본 감사(DeepProve) 읽기 응답(control /admin/dp-audit/*, 감사자 역할). 첨부는 생성 타입 AuditAttachment.
export type { AuditAttachment } from "./generated";

export interface DpSettings {
  rate: number;
  daily_cap: number;
  retention_days: number;
  window_n: number;
  force: boolean;
}

export interface DpSampleRow {
  sample_id: string;
  request_ref: string | null;
  dest_id: string | null;
  dp_reg_id: string | null;
  state: "sampled" | "exported" | "resulted" | "expired" | "bind_failed" | "purged" | string;
  purged: boolean;
  expires_at: string | null;
  window: number | null;
  code: string | null;
  updated: number | null;
}

export interface DpRegistryRow {
  dp_reg_id: string;
  model_id: string;
  model_hash: string;
  capacity: number;
  status: "pending" | "active" | "retired";
  trailing: "none" | "gemma";
  vk_sha256: string | null;
  prompt_rule: string;
  baseline: DpBaselineSummary | null;
}

export interface DpBaselineSummary {
  baseline_id: string;
  n: number;
  k: number;
  ci95?: number[] | null;
  u: number;
  window_n: number;
  m_star: number;
  measured_at?: string | null;
  method?: string | null;
}

export interface DpAggregate {
  n: number;
  mismatches: number;
  m_star: number | null;
  verdict: "G-OK" | "G-ALM" | null;
}

export interface DpBaselineRow {
  dp_reg_id: string;
  baseline: DpBaselineSummary | null;
  aggregate: DpAggregate;
}

export interface DpLedgerRow {
  ts: number;
  event: string;
  sample_id?: string;
  request_ref?: string;
  dest_id?: string;
  dp_reg_id?: string;
  reason?: string;
  code?: string;
  proposal_id?: string;
  proposal?: string;
}

export interface DpProposalRow extends DpLedgerRow {
  proposal_id: string;
  proposal: "suspend_destination" | "check_prover" | "check_node" | string;
  decision: "accept" | "reject" | null;
  decided_by: string | null;
  decided_at: number | null;
}

export interface DpView<T> {
  enabled: boolean;
  view: string;
  settings?: DpSettings;
  rows: T[];
}
