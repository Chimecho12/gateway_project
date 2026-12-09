/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/external_certificate.schema.json (urn:n2sf:gateway:external-certificate:3)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 외부용 확인서(DR-SCH-04, xcert v1, 스키마 판 3) / 요구사항 분석서 4.6.2 계약: xcert_version "1", nonce base64url(16바이트), salt base64url(32바이트), 유효기간 60초, dest_id 는 노드 공용 식별자(모든 기관 같은 값, 예 node-01). 캡슐 안 BHTTP 요청 헤더 n2sf-certificate 로만 나른다(FR-CRT-08). 기관 식별 필드는 담지 않고 cert_commitment 안에만 둔다(FR-CRT-04). boundary_sig 는 boundary_sig 를 뺀 객체의 JCS 에 대한 공용 경계 키(Ed25519) 서명의 base64url(FR-CRT-06). 시각은 10초 단위로 내리고 유효기간 길이는 모든 기관이 같다(FR-CRT-07). 판 2(xcert_version "2", 16진 nonce·salt, 120초)는 받지 않는다.
 */
export interface ExternalCertificate {
  xcert_version: "1";
  nonce: string;
  issued_at: number;
  expires_at: number;
  dest_id: string;
  grade_ceiling: "O" | "S" | "C";
  salt: string;
  body_digest: string;
  cert_commitment: string;
  boundary_kid: string;
  boundary_sig: string;
}

export const ExternalCertificateSchemaId = "urn:n2sf:gateway:external-certificate:3" as const;
