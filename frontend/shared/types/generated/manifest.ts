/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/manifest.schema.json (urn:n2sf:gateway:manifest:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Component = Slot | Document | RagChunk | History | FreeText;
export type Cid = string;
export type Grade = "O" | "S" | "C";
export type DocId = string;
export type Sha256 = string;

/**
 * N2SF 요청 등급 매니페스트 / 요청을 구성요소로 나누고 구성요소마다 등급 표지를 붙인다. 템플릿은 요청마다 정확히 하나다.
 */
export interface Manifest {
  manifest_version: "1";
  request_id: string;
  session: {
    session_id: string;
  };
  template: {
    template_id: string;
    version: number;
  };
  /**
   * @maxItems 64
   */
  components: Component[];
  claimed_grade: Grade;
  render_options?: {
    mark_portions?: boolean;
  };
}
export interface Slot {
  cid: Cid;
  kind: "slot";
  name: string;
  value: string;
  claimed_grade: Grade;
}
export interface Document {
  cid: Cid;
  kind: "document";
  doc_id: DocId;
  content_sha256: Sha256;
  claimed_grade: Grade;
}
export interface RagChunk {
  cid: Cid;
  kind: "rag_chunk";
  doc_id: DocId;
  start: number;
  end: number;
  chunk_sha256: Sha256;
  claimed_grade: Grade;
}
export interface History {
  cid: Cid;
  kind: "history";
  turn_ref: Sha256;
  response_sha256: Sha256;
  claimed_grade: Grade;
}
export interface FreeText {
  cid: Cid;
  kind: "free_text";
  text: string;
  claimed_grade: Grade;
  declaration?: {
    declared_grade: Grade;
    attestation: string;
    declarant_id: string;
    signature: string;
  };
}

export const ManifestSchemaId = "urn:n2sf:gateway:manifest:1" as const;
