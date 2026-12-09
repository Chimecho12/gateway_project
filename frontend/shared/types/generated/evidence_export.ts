/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/evidence_export.schema.json (urn:n2sf:control:evidence-export:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 증적 내보내기 묶음 판 1(FR-LOG-07, IF-UI-02) / 통제 ID 별 판정 건수·확인 상태·최근 사례(request_ref·시각·기록 위치)·기록 위치. 판정 기록 색인만으로 만들며 원문·탐지 값·sub·단말 ID·요청 ID 원값·열쇠는 담지 않는다. digest 는 digest 칸을 뺀 묶음의 JCS SHA-256
 */
export interface EvidenceExport {
  export_version: "1";
  generated_at: number;
  policy_version: string;
  dictionary_version: string;
  record_version: string | null;
  period: {
    since: number | null;
    until: number | null;
  };
  records: number;
  location: {
    [k: string]: string | string[] | undefined;
  };
  controls: {
    control_id: string;
    /**
     * 통제 ID 를 원문으로 확인했는가(NFR-POL-07). 아니면 '부록 1 확인 필요'
     */
    confirmed: boolean;
    scope: string;
    count: number;
    by_action: {
      [k: string]: number | undefined;
    };
    by_code: {
      [k: string]: number | undefined;
    };
    /**
     * @maxItems 20
     */
    recent:
      | []
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ]
      | [
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
          {
            request_ref: null | string;
            ts: number;
            action: "PASS" | "BLOCK" | "HOLD";
            codes: string[];
            location: string | null;
          },
        ];
    location: string | null;
  }[];
  digest: string;
}

export const EvidenceExportSchemaId = "urn:n2sf:control:evidence-export:1" as const;
