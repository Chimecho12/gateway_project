// 비식별 조건판(FR-PTH-09, NFR-SEC-07, PC06). OHTTP 가 기관을 가리려면 넷이 함께 맞아야 한다:
// C1 릴레이와 AI 쪽 운영 주체 분리, C2 여러 기관이 같은 릴레이·같은 키 설정, C3 캡슐 안 기관 식별 정보 없음, C4 내용 속 기관 식별 정보 없음.
// 값은 pathmon 이 정책·관제 통계·범위표에서 계산한 라벨·건수·해시뿐이다(원문 없음). C1·C2 는 운영 약정으로 최종 확인한다.
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { CLAIMS } from "../../../shared/claims";
import type { ConditionsView, ConditionState } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

type Condition = ConditionsView["conditions"][number];

export const CONDITION_STATE: Record<ConditionState, { tone: string; label: string }> = {
  met: { tone: "ok", label: "충족" },
  enforced: { tone: "ok", label: "강제" },
  partial: { tone: "warn", label: "부분" },
  unmet: { tone: "bad", label: "미충족" },
  unknown: { tone: "idle", label: "판단 보류" },
};

/** 조건마다 근거 한 줄(라벨·건수만). */
export function conditionEvidence(c: Condition): string {
  const d = c.detail as Record<string, unknown>;
  if (c.id === "C1") {
    const relays = (d.relays as { relay_id: string; operator: string; role: string }[] | undefined) ?? [];
    const ai = (d.ai_operators as { dest_id: string; operator: string }[] | undefined) ?? [];
    return [
      `릴레이 ${relays.map((r) => `${r.relay_id}(${r.role === "primary" ? "주" : "예비"}, ${r.operator})`).join(", ") || "없음"}`,
      `AI 쪽 ${ai.map((a) => `${a.dest_id}(${a.operator})`).join(", ") || "없음"}`,
      `PC06 ${String(d.pc06_hits ?? 0)}건`,
    ].join(" · ");
  }
  if (c.id === "C2") return `주 릴레이 ${String(d.primary_relay ?? "-")} · 게시값 대조 ${String(d.posting_state ?? "-")} · key_id ${String(d.observed_key_id ?? "-")} · PC08 ${String(d.pc08_hits ?? 0)}건`;
  if (c.id === "C3") {
    const guard = Array.isArray(d.guard) ? (d.guard as string[]).join("·") : "읽지 못함";
    const exp = Array.isArray(d.experiments) && d.experiments.length ? ` · 실험 판 ${(d.experiments as string[]).join(", ")}` : "";
    return `송신 검사 ${guard} · B-IDN ${String(d.b_idn_blocks ?? 0)}건${exp}`;
  }
  const cells = (d.cells as { target: string; status: string; apply: string }[] | undefined) ?? [];
  return `범위표 ${String(d.item ?? "AGY_ID")} ${cells.map((x) => `${x.target}:${x.apply}`).join(", ") || "칸 없음"} · 해시 ${d.scope_match ? "일치" : "불일치"}`;
}

export function ConditionsPage() {
  const board = useApi<ConditionsView>("/v1/pathmon/conditions", 5000);
  return (
    <>
      <PageHead title="비식별 조건" lead={CLAIMS.controlScope} right={<Refresh onClick={board.reload} updatedAt={board.updatedAt} loading={board.loading} />} />
      <Loadable state={board}>
        {(b) => (
          <div className="card" data-testid="conditions">
            <p className="small">
              OHTTP 가 기관을 가리는 것은 아래 넷이 함께 맞을 때다. 게이트웨이가 강제하는 것은 C3 이고, C1·C2 는 운영(릴레이·AI 사업자 약정), C4 는 AI-DLP 범위표가 맡는다.
              운영 중 판 <span className="mono">{b.policy_version}</span> 기준이다.
            </p>
            <DataTable<Condition>
              rows={b.conditions}
              rowKey={(c) => c.id}
              columns={[
                { key: "id", header: "조건", render: (c) => <strong>{c.id}</strong> },
                { key: "t", header: "내용", render: (c) => c.title },
                { key: "o", header: "맡는 쪽", render: (c) => c.owner },
                {
                  key: "s",
                  header: "상태",
                  render: (c) => <span className={`badge tone-${CONDITION_STATE[c.state]?.tone ?? "idle"}`}>{CONDITION_STATE[c.state]?.label ?? c.state}</span>,
                },
                { key: "n", header: "설명", render: (c) => <span className="small">{c.note}</span> },
                { key: "e", header: "근거", render: (c) => <span className="small mono">{conditionEvidence(c)}</span> },
                { key: "r", header: "규칙·출처", render: (c) => <span className="small">{[c.rule, c.basis].filter(Boolean).join(" · ")}</span> },
              ]}
            />
          </div>
        )}
      </Loadable>
    </>
  );
}
