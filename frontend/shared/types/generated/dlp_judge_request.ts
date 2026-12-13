/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/dlp_judge_request.schema.json (urn:n2sf:dlp:judge-request:1.1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;
export type Grade = "O" | "S" | "C";

/**
 * dlp-svc 판정 요청(DR-SCH-02, contract 1.1) / 게이트웨이 core 가 POST /v1/dlp/judge 로 보낸다. 구성요소 본문과 게이트웨이가 읽은 라벨을 넘기고, 등급 결정은 dlp-svc 가 한다. 1.0 대비 추가: claimed_grade, session_floor, components[].available·target·label.sig_ok·notes, texts 배열.
 */
export interface DlpJudgeRequest {
  contract_version: "1.1";
  request_ref: Hex64;
  scope_version: string;
  destination: {
    dest_id: string;
    grade_ceiling: Grade;
  };
  session_floor: Grade;
  claimed_grade: Grade;
  /**
   * @maxItems 64
   */
  components: Component[];
}
export interface Component {
  cid: string;
  kind: "slot" | "document" | "rag_chunk" | "history" | "free_text";
  target: "free_text" | "slot" | "attachment_rag" | "history";
  /**
   * false 면 게이트웨이가 본문·라벨을 확보하지 못한 구성요소(미등록 자료, 해시 불일치, 원장에 없는 대화)
   */
  available: boolean;
  /**
   * @maxItems 2
   */
  texts: [] | [string] | [string, string];
  doc_id?: string | null;
  claimed_grade: Grade;
  label: {
    source: "slot_type" | "registry" | "ledger" | "author" | "none";
    grade: Grade | null;
    sig_ok: boolean;
  };
  notes?: "OTHER_SESSION"[];
}

export const DlpJudgeRequestSchemaId = "urn:n2sf:dlp:judge-request:1.1" as const;
