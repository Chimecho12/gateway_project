// 표시 형식. 참조값(HMAC)은 앞 12자만 보이고, 시각은 기관 표준시(KST)로 적는다.

export function shortRef(ref: string | null | undefined, n = 12): string {
  if (!ref) return "-";
  return ref.length > n ? `${ref.slice(0, n)}…` : ref;
}

export function fmtTime(ts: number | null | undefined): string {
  if (ts === null || ts === undefined || !Number.isFinite(ts)) return "-";
  const d = new Date(ts * 1000);
  return d.toLocaleString("ko-KR", { timeZone: "Asia/Seoul", hour12: false });
}

export function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "-";
  return ms >= 100 ? `${Math.round(ms)}ms` : `${ms.toFixed(2)}ms`;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "-";
  return `${n.toLocaleString("ko-KR")}바이트`;
}

export function fmtPct(x: number | null | undefined, digits = 1): string {
  if (x === null || x === undefined || !Number.isFinite(x)) return "-";
  return `${(x * 100).toFixed(digits)}%`;
}

export function countsText(counts: Record<string, number | undefined> | null | undefined): string {
  if (!counts) return "-";
  const parts = Object.entries(counts)
    .filter(([, v]) => typeof v === "number" && v > 0)
    .map(([k, v]) => `${k} ${v}`);
  return parts.length ? parts.join(", ") : "-";
}
