// 표 부품. 행을 고를 수 있으면 키보드(Enter·Space)로도 고른다. 칸은 React 텍스트로만 그린다.
import type { KeyboardEvent, ReactNode } from "react";

export interface Column<T> {
  key: string;
  header: ReactNode;
  render: (row: T) => ReactNode;
  className?: string;
}

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string | null;
  empty?: ReactNode;
  caption?: string;
  rowLabel?: (row: T) => string;
  /** 행에 더할 클래스(예: 새로 들어온 행 row-new). */
  rowClassName?: (row: T) => string | undefined;
}

export function DataTable<T>({ columns, rows, rowKey, onRowClick, selectedKey, empty, caption, rowLabel, rowClassName }: DataTableProps<T>) {
  const onKey = (e: KeyboardEvent<HTMLTableRowElement>, row: T) => {
    if (onRowClick && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      onRowClick(row);
    }
  };
  return (
    <div className="table-wrap">
      <table className="data">
        {caption ? <caption className="muted small" style={{ textAlign: "left" }}>{caption}</caption> : null}
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} scope="col">
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td className="empty" colSpan={columns.length}>
                {empty ?? "자료 없음"}
              </td>
            </tr>
          ) : (
            rows.map((row) => {
              const key = rowKey(row);
              const cls = [onRowClick ? "clickable" : "", rowClassName?.(row) ?? ""].filter(Boolean).join(" ");
              return (
                <tr
                  key={key}
                  className={cls || undefined}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  onKeyDown={onRowClick ? (e) => onKey(e, row) : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  role={onRowClick ? "button" : undefined}
                  aria-label={onRowClick && rowLabel ? rowLabel(row) : undefined}
                  aria-selected={selectedKey !== undefined ? selectedKey === key : undefined}
                >
                  {columns.map((c) => (
                    <td key={c.key} className={c.className}>
                      {c.render(row)}
                    </td>
                  ))}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
