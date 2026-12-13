// 발표용 예시. 누르면 입력창(과 자료·등급 선언)만 채우고 보내지 않는다. 사람이 고쳐서 보낸다.
// observed 는 로컬 모드에서 실제로 보내 본 결과다(docs/demo_runbook.md '이 입력이면 이 판정' 표와 같은 값).
// 판정은 게이트웨이와 dlp-svc 가 그때그때 하므로, 고친 입력의 결과는 이 표와 다를 수 있다.
import type { Declare } from "./api";

export interface Example {
  id: string;
  label: string;
  text: string;
  docs: string[];
  declare: Declare;
  observed: string;
}

export const EXAMPLES: Example[] = [
  {
    id: "en",
    label: "정상 질문(영어)",
    text: "Summarize the key points of a citizen safety training program in three sentences.",
    docs: [],
    declare: "O",
    observed: "PASS 허용",
  },
  {
    id: "ko",
    label: "정상 질문(한국어)",
    text: "시민 안전 교육 프로그램의 핵심 내용을 세 문장으로 정리해 주세요.",
    docs: [],
    declare: "O",
    observed: "PASS 허용",
  },
  {
    id: "rrn",
    label: "주민등록번호 형태 포함",
    text: "민원인 850615-2345678 건 회신 문안을 작성해 주세요.",
    docs: [],
    declare: "O",
    observed: "BLOCK 차단(I-EVD, D-EVD, B-GRD)",
  },
  {
    id: "c-doc",
    label: "C 등급 자료 첨부",
    text: "첨부한 문서를 세 문장으로 요약해 주세요.",
    docs: ["D-3001"],
    declare: "O",
    observed: "BLOCK 차단(B-GRD)",
  },
];
