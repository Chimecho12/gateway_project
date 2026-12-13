// 공용 부품: 등급 표지, 판정 코드 배지(사전 생성물에서 의미·통제 ID), 배너(실험 정책·시험 관측·12/7 뒤), 흐름도.
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ExperimentBanner, LaterBanner, OBSERVATION_BANNER, ObservationBanner, experimentReasons } from "../shared/components/Banner";
import { ActionBadge, CodeBadge, CodeExplain, ControlId } from "../shared/components/CodeBadge";
import { FlowDiagram, type FlowEdgeSpec, type FlowNodeSpec } from "../shared/components/FlowDiagram";
import { GradeMark } from "../shared/components/GradeMark";
import { CONTROL_TBD, DICTIONARY, codeInfo, parseDictionary } from "../shared/codes";

describe("GradeMark", () => {
  it("C·S·O 를 글자와 접근성 이름으로 보인다", () => {
    render(
      <>
        <GradeMark grade="C" />
        <GradeMark grade="S" />
        <GradeMark grade="O" />
        <GradeMark grade="X" />
      </>,
    );
    expect(screen.getByRole("img", { name: "C 등급(기밀)" }).textContent).toBe("C");
    expect(screen.getByRole("img", { name: "S 등급(민감)" }).className).toContain("grade-s");
    expect(screen.getByRole("img", { name: "O 등급(공개)" })).toBeTruthy();
    expect(screen.getByRole("img", { name: "등급 없음" }).textContent).toBe("-");
  });
});

describe("CodeBadge", () => {
  it("의미·통제 ID 를 판정 코드 사전 생성물에서 읽는다", () => {
    const info = codeInfo("B-GRD");
    expect(info?.control_id).toBe("IF-14");
    render(<CodeBadge code="B-GRD" />);
    const badge = screen.getByText("B-GRD");
    expect(badge.getAttribute("title")).toContain("IF-14");
    expect(badge.getAttribute("title")).toContain(info?.meaning ?? "없음");
    expect(badge.className).toContain("tone-bad");
  });

  it("사전에 없는 코드는 회색으로, 통제 미확인은 '부록 1 확인 필요'로 보인다", () => {
    render(
      <>
        <CodeBadge code="Z-NOPE" />
        <ControlId id={CONTROL_TBD} />
        <ActionBadge action="HOLD" />
      </>,
    );
    expect(screen.getByText("Z-NOPE").className).toContain("tone-idle");
    expect(screen.getByText("Z-NOPE").getAttribute("title")).toContain("사전에 없는");
    expect(screen.getByText(CONTROL_TBD)).toBeTruthy();
    expect(screen.getByText(/HOLD/).className).toContain("tone-warn");
  });

  it("코드 설명표는 코드마다 통제 ID 와 근거를 한 줄씩 보인다", () => {
    render(<CodeExplain codes={["D-DRF", "B-GRD"]} />);
    expect(screen.getAllByRole("row")).toHaveLength(3);
    expect(screen.getByText("IF-14")).toBeTruthy();
  });

  it("사전 형식이 틀리면 거부한다", () => {
    expect(() => parseDictionary({ codes: "x" })).toThrow();
    expect(DICTIONARY.codes.length).toBeGreaterThan(20);
  });
});

describe("배너", () => {
  it("시험 관측 배너는 '실제 운영에서는 볼 수 없음'을 보인다", () => {
    render(<ObservationBanner serverText="실제 운영에서는 볼 수 없음" />);
    const note = screen.getByRole("note", { name: "시험 관측 배너" });
    expect(note.textContent).toContain(OBSERVATION_BANNER);
    expect(OBSERVATION_BANNER).toBe("실제 운영에서는 볼 수 없음");
  });

  it("실험 정책 배너는 이유가 있을 때만 나타난다", () => {
    const { container, rerender } = render(<ExperimentBanner reasons={experimentReasons({ transport_mode: "ohttp_required" })} />);
    expect(container.querySelector("[data-banner=experiment]")).toBeNull();
    rerender(<ExperimentBanner reasons={experimentReasons({ transport_mode: "plain_allowed", experiments: { ohttp_only: true } })} />);
    expect(experimentReasons({ experiments: { ohttp_only: false, current_certificate: true } }).join(" ")).toContain("현행 확인서(O1)");
    const note = screen.getByRole("note", { name: "실험 정책 배너" });
    expect(note.textContent).toContain("평문 허용");
    expect(note.textContent).toContain("경로 ②");
  });

  it("12/7 뒤 배너", () => {
    render(<LaterBanner what="단말 화면" />);
    expect(screen.getByText("12/7 뒤")).toBeTruthy();
  });
});

describe("FlowDiagram", () => {
  const specs = (n: number): { nodes: FlowNodeSpec[]; edges: FlowEdgeSpec[] } => ({
    nodes: [
      { id: "a", title: "A", meta: [`${n}건`], x: 0, y: 0 },
      { id: "b", title: "B", meta: [`${n}건`], x: 240, y: 0 },
      { id: "c", title: "C", x: 480, y: 0 },
    ],
    edges: [
      { id: "a-b", source: "a", target: "b", title: "구간 1", lines: [`${n}건`], tone: "ok" },
      { id: "b-c", source: "b", target: "c", title: "구간 2", lines: [], tone: "bad" },
    ],
  });

  it("응답을 새로 읽어 노드 객체가 바뀌어도 선과 이름표를 모두 그린다", () => {
    const first = specs(1);
    const { container, rerender } = render(<FlowDiagram label="시험 흐름도" nodes={first.nodes} edges={first.edges} />);
    expect(container.querySelectorAll("button.flow-label")).toHaveLength(2);
    const next = specs(2);
    rerender(<FlowDiagram label="시험 흐름도" nodes={next.nodes} edges={next.edges} />);
    const labels = [...container.querySelectorAll("button.flow-label")];
    expect(labels).toHaveLength(2);
    expect(labels[0]?.textContent).toContain("2건");
  });
});

describe("모델 이름 표시", () => {
  it("모델 식별자에 사람이 읽는 이름을 붙이고, 정책 판 표지로 승인 모델을 적는다", async () => {
    const { approvedModelsOf, modelLabel } = await import("../shared/models");
    expect(modelLabel("gpt2")).toBe("GPT-2 124M");
    expect(modelLabel("gemma-3-270m-it")).toBe("Gemma 3 270M-it");
    expect(modelLabel("mock-llm-1")).toBe("모의 모델(mock-llm-1)");
    expect(modelLabel("other-model")).toBe("other-model");
    expect(modelLabel(null)).toBe("-");
    expect(approvedModelsOf("p-2026-12-04-lab-1-gpt2")).toBe("GPT-2 124M");
    expect(approvedModelsOf("p-2026-12-04-lab-1-gemma3")).toBe("Gemma 3 270M-it");
    expect(approvedModelsOf("p-2026-12-04-lab-1-ohttp-only-gemma3")).toBe("Gemma 3 270M-it");
    expect(approvedModelsOf("p-2026-12-04-lab-1-gpt2-gemma3")).toBe("GPT-2 124M·Gemma 3 270M-it(바꾸는 중)");
    expect(approvedModelsOf("p-2026-12-04-lab-1")).toBe("모의 모델");
    expect(approvedModelsOf(null)).toBe("-");
  });
});
