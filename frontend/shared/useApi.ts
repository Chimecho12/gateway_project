// 읽기 API 를 부르는 훅. 화면이 닫히면 요청을 끊고, poll 을 주면 그 간격(ms)으로 다시 읽는다.
// 다시 읽을 때는 앞서 받은 ETag 를 보내 바뀐 것이 없으면(304) 본문 없이 갱신 시각만 바꾼다(관제 1~3초 주기의 서버 부담을 줄인다).
import { useCallback, useEffect, useRef, useState } from "react";
import { apiGetConditional } from "./api";

export interface ApiState<T> {
  data: T | null;
  error: unknown;
  loading: boolean;
  reload: () => void;
  updatedAt: number | null;
}

export function useApi<T>(path: string | null, poll?: number): ApiState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(path !== null);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [tick, setTick] = useState(0);
  const lastPath = useRef<string | null>(null);
  const etag = useRef<string | null>(null);

  const reload = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (path === null) {
      setData(null);
      setLoading(false);
      etag.current = null;
      return undefined;
    }
    if (lastPath.current !== path) {
      setData(null);
      lastPath.current = path;
      etag.current = null;
    }
    const ctl = new AbortController();
    setLoading(true);
    apiGetConditional<T>(path, etag.current, ctl.signal)
      .then((r) => {
        if (ctl.signal.aborted) return;
        etag.current = r.etag;
        if (!r.notModified) setData(r.data);
        setError(null);
        setUpdatedAt(Date.now());
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setError(e);
      })
      .finally(() => {
        if (!ctl.signal.aborted) setLoading(false);
      });
    return () => ctl.abort();
  }, [path, tick]);

  useEffect(() => {
    if (!poll || path === null) return undefined;
    const id = window.setInterval(() => setTick((t) => t + 1), poll);
    return () => window.clearInterval(id);
  }, [poll, path]);

  return { data, error, loading, reload, updatedAt };
}
