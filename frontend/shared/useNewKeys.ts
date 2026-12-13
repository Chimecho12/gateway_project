// 표에 새로 들어온 행 표시. 처음 받은 목록은 새 행으로 보지 않고, 그 뒤 처음 보는 열쇠만 holdMs 동안 돌려준다.
// 실시간 관제(pathctl)와 판정 기록(admin)이 같은 훅을 쓴다.
import { useEffect, useMemo, useRef, useState } from "react";

const MAX_SEEN = 5000;

/** scope 가 바뀌면(예: 거르기 조건) 처음 받은 목록처럼 다시 시작한다. */
export function useNewKeys(keys: readonly string[] | null, holdMs = 6000, scope = ""): ReadonlySet<string> {
  const seen = useRef<Set<string> | null>(null);
  const lastScope = useRef(scope);
  const [fresh, setFresh] = useState<ReadonlyMap<string, number>>(new Map());
  const signature = keys === null ? null : keys.join("|");

  // 열쇠 목록의 내용(signature)이 바뀔 때만 다시 본다
  useEffect(() => {
    if (lastScope.current !== scope) {
      lastScope.current = scope;
      seen.current = null;
      setFresh(new Map());
    }
    if (keys === null) return;
    if (seen.current === null) {
      seen.current = new Set(keys);
      return;
    }
    const known = seen.current;
    const added = keys.filter((k) => !known.has(k));
    for (const k of added) known.add(k);
    if (known.size > MAX_SEEN) seen.current = new Set(keys);
    if (added.length === 0) return;
    const until = Date.now() + holdMs;
    setFresh((prev) => {
      const next = new Map(prev);
      for (const k of added) next.set(k, until);
      return next;
    });
  }, [signature, scope]);

  useEffect(() => {
    if (fresh.size === 0) return undefined;
    const soonest = Math.min(...fresh.values());
    const id = window.setTimeout(
      () => {
        const now = Date.now();
        setFresh((prev) => new Map([...prev].filter(([, t]) => t > now)));
      },
      Math.max(0, soonest - Date.now()) + 20,
    );
    return () => window.clearTimeout(id);
  }, [fresh]);

  return useMemo(() => new Set(fresh.keys()), [fresh]);
}
