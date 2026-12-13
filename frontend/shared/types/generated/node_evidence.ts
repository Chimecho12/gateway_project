/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/node_evidence.schema.json (urn:n2sf:node:evidence:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 노드 처리 증거 v1(DR-SCH-05) / 노드가 응답 캡슐 안 응답 본문의 n2sf_evidence 필드에 넣는다. sig = base64url(Ed25519(JCS(sig 를 뺀 객체))), 서명 키는 node_kid 의 노드 증거 키. xcert_hash = SHA-256(JCS(받은 확인서)), request_digest = SHA-256(salt || JCS(받은 본문)), response_digest = SHA-256(JCS(n2sf_evidence 를 뺀 응답 본문)), model_hash = 서빙 가중치 파일 SHA-256(기동 시 계산), nonce = 확인서 nonce.
 */
export interface NodeEvidence {
  evidence_version: "1";
  xcert_hash: Hex64;
  request_digest: Hex64;
  response_digest: Hex64;
  model_id: string;
  model_hash: Hex64;
  node_kid: string;
  nonce: string;
  processed_at: number;
  sig: string;
}

export const NodeEvidenceSchemaId = "urn:n2sf:node:evidence:1" as const;
