/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/telemetry_event.schema.json (urn:n2sf:telemetry:event:3)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 텔레메트리 이벤트 v3(DR-SCH-07) / core·egress 가 단계마다 경계 VM 내부의 pathmon(N2SF_PATHMON_URL, POST /v1/events)으로만 보낸다. 원문·식별자 원값은 넣지 않는다. request_ref·terminal_ref·actor_ref 는 기관 HMAC 참조값, 크기는 구간값만 남긴다. 판 2: actor_ref(B-PTH 경보를 사용자 참조값별로 묶는 값, 원값 없음)를 더했고 서명은 전송 시각을 포함한다(backend/common/telemetry.py). 판 3: resp_kind 에 unencapsulated(릴레이 응답이 message/ohttp-res 가 아님, 상태 번호와 상관없이 버리고 센다, FR-ENC-07)를 더했다. egress 이벤트의 key_id·key_config_sha256 은 그 요청에 실제로 쓴 게시값 키 설정이고, req_bytes_bucket 은 패딩을 켜면 패딩 뒤 BHTTP 길이의 구간이다.
 */
export interface TelemetryEvent {
  event_version: "3";
  ts: number;
  source: "core" | "egress";
  request_ref: Hex64 | null;
  terminal_ref: Hex64 | null;
  /**
   * core 가 B-PTH 를 낸 단계에만 넣는 사용자 참조값(기관 HMAC 하위 키 actor-ref). pathmon 이 PC01 경보를 창마다 한 번으로 묶는 데만 쓰고 화면·API 로 내보내지 않는다
   */
  actor_ref: Hex64 | null;
  stage:
    | "auth"
    | "posture"
    | "format"
    | "dlp"
    | "certificate"
    | "send"
    | "import"
    | "deliver"
    | "record"
    | "egress_sent"
    | "egress_failed";
  transport: ("plain" | "ohttp-only" | "ohttp" | "internal") | null;
  relay_id: string | null;
  dest_id: string | null;
  key_id: number | null;
  key_config_sha256: Hex64 | null;
  /**
   * 12/7 뒤 원격 증명 결과 자리. 지금은 null
   */
  attestation: string | null;
  req_bytes_bucket: number | null;
  resp_kind: "json" | "ohttp" | "unencapsulated" | "error" | "none" | null;
  latency_ms: number;
  verdict: "pass" | "block" | "hold" | "skipped" | "unknown" | "error";
  codes: string[];
  policy_version: string | null;
}

export const TelemetryEventSchemaId = "urn:n2sf:telemetry:event:3" as const;
