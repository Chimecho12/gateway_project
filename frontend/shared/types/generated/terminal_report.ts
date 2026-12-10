/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/terminal_report.schema.json (urn:n2sf:terminal:report:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 단말 상태 보고(IF-API-02 POST /agent/report, FR-ICN-02) / 단말 에이전트(UEM 모사)가 mTLS(단말 인증서)로 에이전트 수신에 보내는 상태 보고. 질의 결과는 osquery 데몬 기록과 같은 모양(name, action snapshot, unixTime, snapshot 행 배열, 행 값은 문자열)이다. 단말 ID·사용자·호스트 이름·경로·명령줄은 넣지 않는다(신원은 인증서로만). 방화벽 규칙은 원문 대신 규칙 해시(rules_sha256)와 개수만 보낸다. self_check 는 에이전트 자체 판단(COMPLIANT·NONCOMPLIANT)이며 core 는 이것을 믿지 않고 서명 정책의 기대 해시와 다시 비교한다.
 */
export interface TerminalReport {
  typ: "n2sf-terminal-report";
  report_version: "1";
  /**
   * 에이전트 기동마다 1 부터 늘리는 보고 번호
   */
  seq: number;
  /**
   * 보낸 시각(유닉스 초, 에이전트 시계). 수신 시각은 수신 쪽 시계로 따로 남긴다
   */
  sent_at: number;
  agent: {
    agent_version: string;
    /**
     * osquery-sim: osquery 와 같은 질의·형식을 흉내 내는 모의 수집기(이 실습). osquery: 실제 osqueryi
     */
    collector: "osquery-sim" | "osquery";
  };
  /**
   * @minItems 3
   * @maxItems 8
   */
  queries:
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ]
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ]
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ]
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ]
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ]
    | [
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
        {
          name: "os_version" | "n2sf_firewall" | "n2sf_agent" | "osquery_info";
          action: "snapshot";
          unixTime: number;
          /**
           * @maxItems 4
           */
          snapshot:
            | []
            | [
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ]
            | [
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
                {
                  [k: string]: string | undefined;
                },
              ];
        },
      ];
}

export const TerminalReportSchemaId = "urn:n2sf:terminal:report:1" as const;
