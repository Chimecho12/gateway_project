// 흐름도 부품(React Flow). 노드·선 이름표는 React 텍스트로만 그리고(HTML 삽입 없음), 선 이름표를 누르면 그 선을 고른다.
// 같은 내용을 표로도 보이는 쪽(화면)에서 이 부품과 함께 쓴다(캔버스를 못 쓰는 환경·키보드 사용자).
import { useMemo } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  getBezierPath,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { Tone } from "../codes";

export interface FlowNodeSpec {
  id: string;
  title: string;
  meta?: string[];
  x: number;
  y: number;
  tone?: Tone;
  dashed?: boolean;
}

export interface FlowEdgeSpec {
  id: string;
  source: string;
  target: string;
  title: string;
  lines: string[];
  tone: Tone;
  dashed?: boolean;
}

const MAX_ITEMS = 60;
// 노드 크기와 연결점을 고정한다. 응답을 새로 읽을 때마다 노드 객체가 새로 만들어지면 React Flow 는 잰 크기를
// 잃고(measured 없음) 선을 그리지 않으므로, 측정에 기대지 않고 크기·연결점을 노드에 직접 준다.
export const NODE_W = 150;
export const NODE_H = 74;
const HANDLES = [
  { type: "target" as const, position: Position.Left, x: 0, y: NODE_H / 2 },
  { type: "source" as const, position: Position.Right, x: NODE_W, y: NODE_H / 2 },
];
const STROKE: Record<Tone, string> = {
  ok: "var(--c-ok)",
  warn: "var(--c-warn)",
  bad: "var(--c-bad)",
  idle: "var(--c-idle)",
  info: "var(--c-accent)",
};
const STROKE_HEX: Record<Tone, string> = { ok: "#1d7347", warn: "#8f5a00", bad: "#b3261e", idle: "#5f6673", info: "#2453c7" };

type BoxData = { title: string; meta: string[]; tone: Tone; dashed: boolean };
type BoxNodeType = Node<BoxData, "box">;

function BoxNode({ data }: NodeProps<BoxNodeType>) {
  return (
    <div className={`flow-node tone-${data.tone}${data.dashed ? " dashed" : ""}`}>
      <Handle type="target" position={Position.Left} isConnectable={false} />
      <div className="name">{data.title}</div>
      {data.meta.map((m) => (
        <div className="meta" key={m}>
          {m}
        </div>
      ))}
      <Handle type="source" position={Position.Right} isConnectable={false} />
    </div>
  );
}

type LabeledData = { title: string; lines: string[]; tone: Tone; dashed: boolean; picked: boolean; onPick?: (id: string) => void };
type LabeledEdgeType = Edge<LabeledData, "labeled">;

function LabeledEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data, markerEnd }: EdgeProps<LabeledEdgeType>) {
  const [path, labelX, labelY] = getBezierPath({ sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition });
  const tone = data?.tone ?? "idle";
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={markerEnd}
        style={{ stroke: STROKE[tone], strokeWidth: data?.picked ? 4 : 2.5, strokeDasharray: data?.dashed ? "6 5" : undefined }}
      />
      <EdgeLabelRenderer>
        <button
          type="button"
          className="flow-label nodrag nopan"
          style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`, borderColor: STROKE[tone] }}
          aria-pressed={data?.picked ?? false}
          data-edge={id}
          onClick={() => data?.onPick?.(id)}
        >
          <span className="t">{data?.title}</span>
          {(data?.lines ?? []).map((l, i) => (
            <span key={`${i}-${l}`} style={{ display: "block" }}>
              {l}
            </span>
          ))}
        </button>
      </EdgeLabelRenderer>
    </>
  );
}

const nodeTypes = { box: BoxNode };
const edgeTypes = { labeled: LabeledEdge };

export interface FlowDiagramProps {
  nodes: readonly FlowNodeSpec[];
  edges: readonly FlowEdgeSpec[];
  selected?: string | null;
  onSelectEdge?: (id: string) => void;
  label: string;
}

export function FlowDiagram({ nodes, edges, selected, onSelectEdge, label }: FlowDiagramProps) {
  const rfNodes = useMemo<BoxNodeType[]>(
    () =>
      nodes.slice(0, MAX_ITEMS).map((n) => ({
        id: n.id,
        type: "box",
        position: { x: n.x, y: n.y },
        width: NODE_W,
        height: NODE_H,
        handles: HANDLES,
        data: { title: n.title, meta: n.meta ?? [], tone: n.tone ?? "idle", dashed: Boolean(n.dashed) },
        draggable: false,
        selectable: false,
        connectable: false,
      })),
    [nodes],
  );
  const rfEdges = useMemo<LabeledEdgeType[]>(
    () =>
      edges.slice(0, MAX_ITEMS).map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        type: "labeled",
        markerEnd: { type: MarkerType.ArrowClosed, color: STROKE_HEX[e.tone] },
        data: { title: e.title, lines: e.lines, tone: e.tone, dashed: Boolean(e.dashed), picked: selected === e.id, onPick: onSelectEdge },
        selectable: false,
      })),
    [edges, selected, onSelectEdge],
  );
  return (
    <div className="flow-wrap" role="figure" aria-label={label}>
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={{ padding: 0.06 }}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        zoomOnScroll={false}
        preventScrolling={false}
        minZoom={0.3}
        maxZoom={1.6}
        onEdgeClick={(_, edge) => onSelectEdge?.(edge.id)}
      />
    </div>
  );
}
