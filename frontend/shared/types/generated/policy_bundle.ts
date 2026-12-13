/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/policy_bundle.schema.json (urn:n2sf:policy:bundle:8)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 정책 묶음(DR-SCH-08) / 원본은 config/policy/policy.json. provision 이 계산값(key_pins 의 config_sha256)을 채운 뒤 정책 서명 키(Ed25519, sig = {key_id, value})로 서명해 core 상태 디렉터리에 둔다. core 는 기동 때 서명을 검증하고 적재한다. 판 3: 서명 대상에 용도 필드 typ(n2sf-policy-bundle)를 넣는다(R1-L6). 판 4: 단조 증가 발행 번호 issue 를 서명 대상에 넣고, 운영 중에는 받은 번호보다 낮은 묶음을 받지 않는다(R2-M4, 판 2·3 은 받지 않음). 판 5: 목적지 xcert_dest_id(외부용 확인서 dest_id, 분석서 4.6.2 노드 공용 식별자, 모든 기관이 같은 값), transport.key_posting(키 설정이 공용 게시값과 다를 때 PC08 동작), experiments.api_key_in_capsule(PC04 시나리오 실험 판)을 더했다. 판 6(D3): 승인 노드·모델마다 근거(provenance: 출처·등록자·승인자·승인 초안, GOV-REF-01), 검사 범위표 내용 해시(scope_sha256), 2인 승인 근거(approval: control 의 승인 전용 열쇠 POL-APPROVE-01 로 서명한 승인서, 작성자 ≠ 승인자, INV-POL-01)를 더했다. 서명은 관리 PC 도구가 승인된 초안만 받아 한다(결정 4). 판 7(D4): 단말 상태 칸 terminals(강제 여부, heartbeat 시한, 보고 주기, 기준 방화벽 프로필 해시, 결정 6·NFR-AVL-04)를 더했다. 판 8(D6): 릴레이 A·B(transport.relays 역할 primary·backup, 분석서 4.6.5, FR-LAB-08·FR-PTH-08)와 경로 관제 위험 규칙 임계 risk_thresholds(PC05 릴레이 이상, PC07 증거 위반 비율, 문서에 수치가 없어 시작값)를 더했다. 주 릴레이 전환은 여는 방향이라 제안 → 2인 승인 → 관리 PC 서명으로만 바뀐다(GOV-POL-03). 새로 서명하는 묶음은 판 8 이고 판 4~7 도 읽는다(없는 칸은 기본값, terminals 는 강제 켬·시한 60초·규칙 해시 비교 없음, 릴레이 역할 ohttp_relay 는 주, 예전 이름 relay-lab-1 은 relay-a, 임계는 시작값). 승인서가 없는 판 6~8 묶음은 기준 판(provision 과 VM 묶음 첫 판)뿐이다.
 */
export interface PolicyBundle {
  typ: "n2sf-policy-bundle";
  /**
   * 서명 도구는 늘 8 로 쓴다. 4~7 은 읽기만(없는 칸은 기본값)
   */
  bundle_version: "4" | "5" | "6" | "7" | "8";
  /**
   * 단조 증가 발행 번호. provision 은 원본 값(1), lab.tools.policy 는 지금까지 쓴 가장 큰 번호 + 1 로 서명한다
   */
  issue: number;
  policy_version: string;
  scope_version: string;
  /**
   * 판 6: 검사 범위표(config/dlp_scope/scope.yaml)를 읽은 값의 JCS SHA-256(backend.dlp.scope.scope_digest). 원본은 provision 자리표시자이고 provision·관리 PC 도구가 채운다. control 의 범위표 현황이 실제 범위표와 대조한다(GOV-POL-01·02)
   */
  scope_sha256?: string;
  /**
   * 판 6: 2인 승인 근거. 형식은 policy_approval 스키마(승인서 안에 control 의 서명이 따로 있다). draft_hash 는 이 묶음에서 issue·approval·sig 를 뺀 객체의 JCS SHA-256 과 같아야 한다. 없으면 기준 판
   */
  approval?: {
    [k: string]: unknown | undefined;
  };
  description?: string;
  transport: {
    mode: "ohttp_required" | "plain_allowed";
    /**
     * Items: 판 8: 주(primary) 하나와 예비(backup) 하나 이하. egress 는 주 릴레이로만 보낸다. 운영 주체 라벨이 주 릴레이·AI 쪽 운영 주체와 다른 예비만 전환 대상(IF-NET-05). ohttp_relay 는 판 4~7 의 단일 릴레이(주로 읽음)
     */
    relays: {
      relay_id: string;
      operator: string;
      role: "primary" | "backup" | "ohttp_relay";
    }[];
    key_pins: {
      dest_id: string;
      key_id: number;
      config_sha256: string;
    }[];
    /**
     * FR-ENC-08: 켜면 egress 가 캡슐 안 BHTTP 요청 끝에 0 바이트를 덧붙여 길이를 bucket_bytes 의 배수로 맞춘다(RFC 9292 3.8절). 기본 끔
     */
    padding: {
      enabled: boolean;
      bucket_bytes: number;
    };
    unencapsulated_response: "discard";
    /**
     * FR-ENC-06·PC08: egress 가 쓰는 키 설정이 공용 게시값(등록 때 모든 기관에 나눈 값)과 다를 때 pathmon 동작. warn = 경고만, suspend = 경고 뒤 목적지 정지(닫는 방향). 없으면 warn
     */
    key_posting?: {
      on_mismatch: "warn" | "suspend";
    };
  };
  /**
   * @minItems 1
   */
  destinations: [
    {
      dest_id: string;
      /**
       * 외부용 확인서 dest_id(분석서 4.6.2: 노드 공용 식별자, 모든 기관이 같은 값, 예 node-01). 없으면 dest_id
       */
      xcert_dest_id?: string;
      operator: string;
      description?: string;
      grade_ceiling: "O" | "S" | "C";
      status: "active" | "suspended";
      route: "ohttp" | "internal";
      /**
       * @minItems 1
       */
      request_models: [string, ...string[]];
      approved_node_kids: string[];
      /**
       * 판 6: 승인 노드 키(approved_node_kids)마다 근거. 키 집합이 approved_node_kids 와 같아야 한다
       */
      node_provenance?: {
        [k: string]: Provenance | undefined;
      };
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
        provenance?: Provenance;
      }[];
    },
    ...{
      dest_id: string;
      /**
       * 외부용 확인서 dest_id(분석서 4.6.2: 노드 공용 식별자, 모든 기관이 같은 값, 예 node-01). 없으면 dest_id
       */
      xcert_dest_id?: string;
      operator: string;
      description?: string;
      grade_ceiling: "O" | "S" | "C";
      status: "active" | "suspended";
      route: "ohttp" | "internal";
      /**
       * @minItems 1
       */
      request_models: [string, ...string[]];
      approved_node_kids: string[];
      /**
       * 판 6: 승인 노드 키(approved_node_kids)마다 근거. 키 집합이 approved_node_kids 와 같아야 한다
       */
      node_provenance?: {
        [k: string]: Provenance | undefined;
      };
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
        provenance?: Provenance;
      }[];
    }[],
  ];
  /**
   * 판 7: 단말 상태 확인(FR-ICN-01·02, NFR-AVL-04, 결정 6). enforce 가 true 면 core 2단계가 허용이 아닌 단말(보고 없음·시한 초과·규칙 해시 불일치·격리)을 B-DEV 로 막는다. 끄는 판도 2인 승인을 거친다
   */
  terminals?: {
    enforce: boolean;
    /**
     * 마지막 보고에서 이 시간이 지나면 시한 초과(stale). 문서에 수치가 없어 시작값 60초(코디네이터 기본값)
     */
    heartbeat_ttl_seconds: number;
    /**
     * 에이전트 보고 주기(수신 응답으로 알린다). 시한보다 짧아야 한다
     */
    report_interval_seconds: number;
    profile: {
      profile_id: string;
      /**
       * 기준 방화벽 프로필(config/terminal/profile.json)의 규칙 해시. 원본은 provision 자리표시자이고 provision·관리 PC 도구가 채운다
       */
      rules_sha256: string;
    };
  };
  /**
   * 판 8: 경로 관제 위험 규칙 임계(FR-PTH-05·08). 문서에 수치가 없어 시작값을 서명 정책 칸으로 둔다(코디네이터 기본값). 판 4~7 묶음은 시작값을 쓴다
   */
  risk_thresholds?: {
    /**
     * 릴레이 이상(PC05): 창 안 릴레이별 오류율·p95 지연(egress 왕복)·비캡슐 응답 수. 넘으면 경고하고 주 릴레이면 예비 전환 제안
     */
    pc05: {
      window_seconds: number;
      min_samples: number;
      error_rate: number;
      p95_ms: number;
      unencapsulated_burst: number;
    };
    /**
     * 증거 위반 비율(PC07): 창 안 목적지별 반입 판정 가운데 D-EVI·D-RPL 비율. 넘으면 경고하고 보류 정책(목적지 정지 판) 제안
     */
    pc07: {
      window_seconds: number;
      min_samples: number;
      ratio: number;
    };
  };
  auto_rules: {
    suspend_on: ("D-FNO" | "D-DRF" | "D-SWP" | "D-RPL" | "D-EVI")[];
  };
  experiments: {
    /**
     * true 일 때만 경로 ②(OHTTP 단독, 확인서·처리 증거 끔)를 허용한다
     */
    ohttp_only: boolean;
    /**
     * true 이고 요청자가 실험자 역할일 때만 경로 ③ 에서 현행 확인서(기관 키 서명·세션 연쇄, FR-CRT-09 의 O1 구성)를 노드에 보낸다. 기본은 외부용 확인서
     */
    current_certificate: boolean;
    /**
     * true 이면 egress 가 캡슐 안 BHTTP 헤더에 기관 API 키(authorization)를 넣으려 한다. 식별 위생 검사가 B-IDN 으로 막는 것을 보이는 PC04 시나리오·H 구성 대조용 실험 판. 없으면 false
     */
    api_key_in_capsule?: boolean;
  };
  sig?: {
    key_id: string;
    value: string;
  };
}
/**
 * 승인 목록 근거(GOV-REF-01). 등록자·승인자는 관리자 HMAC 참조값(16진수 16자) 또는 provision(기준 판). 초안에서는 비울 수 있고(null) control 이 작성자·승인자로 채운다. 서명된 판 6 묶음에는 비운 칸이 없어야 한다
 */
export interface Provenance {
  /**
   * 출처(예: huggingface:openai-community/gpt2@리비전, provision:노드 증거 키)
   */
  source: string;
  registered_by: string | null;
  approved_by: string | null;
  /**
   * 승인한 초안 번호(control) 또는 provision
   */
  approved_in: string | null;
}

export const PolicyBundleSchemaId = "urn:n2sf:policy:bundle:8" as const;
