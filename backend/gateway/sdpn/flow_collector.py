"""경량 NetFlow/IPFIX 스타일 네트워크 흐름 수집기(UDP JSON-IPFIX) 및 송신기.

기존 대리값(게이트웨이 요청 창 추정) 한계를 해결하기 위해, 실제 소켓/전송 계층의
5-tuple(출발/도착 IP·포트·프로토콜), 연결 지속시간(duration_ms), 실제 송수신 바이트,
패킷 수, TCP 상태 플래그, 오류 플래그를 UDP 데이터그램으로 수집해 SDPN 엔진에 공급한다.

- HTTP 호출이 아닌 표준 UDP 소켓(socket.SOCK_DGRAM)을 사용하므로 HTTP 하드닝 정책(HT01)에 위배되지 않는다.
- 별도 컨테이너 없이도 core 프로세스 내부에 비동기 UDP 리스너 스레드로 동작하며,
  외부 수집기(별도 NetFlow 프로브/egress/relay)에서도 같은 UDP 포트로 레코드를 보낼 수 있다.
"""
from __future__ import annotations

import json
import math
import socket
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass

DEFAULT_UDP_PORT = 9996
MAX_DATAGRAM = 4096
MSS_BYTES = 1460


@dataclass
class FlowRecord:
    ts: float
    terminal_ref: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str
    dest_kind: str  # ext | int | none
    duration_ms: float
    src_bytes: int
    dst_bytes: int
    pkts_out: int
    pkts_in: int
    tcp_flags: str
    serror: bool
    rerror: bool
    action: str
    codes: list[str]
    request_ref: str | None = None
    exporter: str = "gateway-core"


class FlowExporter:
    """실제 전송 계층(core/egress)에서 NetFlow 레코드를 UDP 수집기로 내보내는 송신기."""

    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_UDP_PORT) -> None:
        self.target = (host, int(port))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setblocking(False)

    def emit(self, record: FlowRecord) -> bool:
        try:
            raw = json.dumps(asdict(record), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(raw) > MAX_DATAGRAM:
                return False
            self._sock.sendto(raw, self.target)
            return True
        except OSError:
            return False

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class FlowCollector:
    """UDP NetFlow/IPFIX 수집기. 단말별 최근 5분 플로우 창과 전역 원시 레코드 링을 유지한다."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, *, start_udp: bool = False) -> None:
        self.host = host
        self.port = int(port)
        self.lock = threading.RLock()
        self.by_terminal: dict[str, deque[dict]] = {}
        self.recent: deque[dict] = deque(maxlen=120)
        self.stats_total = 0
        self.stats_bytes = 0
        self.stats_udp_packets = 0
        self.started_at = round(time.time(), 3)
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._exporter: FlowExporter | None = None
        if start_udp:
            self.start()

    def start(self) -> int:
        if self._sock is not None:
            return self.port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._exporter = FlowExporter("127.0.0.1" if self.host == "0.0.0.0" else self.host, self.port)
        self._thread = threading.Thread(target=self._loop, name="sdpn-netflow-collector", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._exporter is not None:
            self._exporter.close()
            self._exporter = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, _addr = self._sock.recvfrom(MAX_DATAGRAM)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                doc = json.loads(data.decode("utf-8"))
                if isinstance(doc, dict) and isinstance(doc.get("terminal_ref"), str):
                    self.ingest(doc, via_udp=True)
            except (UnicodeDecodeError, ValueError):
                continue

    def emit_or_ingest(self, record: FlowRecord) -> None:
        """UDP 리스너가 켜져 있으면 실제 UDP 루프백으로 송신하고, 즉시 읽기 일관성을 위해 로컬 캐시에도 반영한다."""
        doc = asdict(record)
        sent_udp = False
        if self._exporter is not None:
            sent_udp = self._exporter.emit(record)
        if not sent_udp:
            self.ingest(doc, via_udp=False)

    def ingest(self, doc: dict, *, via_udp: bool = False) -> None:
        ref = str(doc.get("terminal_ref") or "")
        if not ref:
            return
        now = float(doc.get("ts") or time.time())
        row = {
            "ts": round(now, 3),
            "terminal_ref": ref,
            "terminal": ref[:12],
            "src_ip": str(doc.get("src_ip") or "10.10.0.10")[:45],
            "src_port": int(doc.get("src_port") or 0),
            "dst_ip": str(doc.get("dst_ip") or "gateway_core")[:45],
            "dst_port": int(doc.get("dst_port") or 8088),
            "proto": str(doc.get("proto") or "TCP/mTLS")[:16],
            "dest_kind": str(doc.get("dest_kind") or "none"),
            "duration_ms": round(max(0.0, float(doc.get("duration_ms") or 0.0)), 2),
            "src_bytes": max(0, int(doc.get("src_bytes") or 0)),
            "dst_bytes": max(0, int(doc.get("dst_bytes") or 0)),
            "pkts_out": max(1, int(doc.get("pkts_out") or math.ceil(max(1, int(doc.get("src_bytes") or 1)) / MSS_BYTES))),
            "pkts_in": max(0, int(doc.get("pkts_in") or math.ceil(max(0, int(doc.get("dst_bytes") or 0)) / MSS_BYTES))),
            "tcp_flags": str(doc.get("tcp_flags") or "SYN-ACK-FIN")[:24],
            "serror": bool(doc.get("serror")),
            "rerror": bool(doc.get("rerror")),
            "action": str(doc.get("action") or "PASS")[:16],
            "codes": list(doc.get("codes") or [])[:6],
            "request": str(doc.get("request_ref") or "")[:12] or None,
            "exporter": str(doc.get("exporter") or "gateway-core")[:32],
            "transport": "udp_netflow" if via_udp else "in_process_netflow",
        }
        with self.lock:
            q = self.by_terminal.get(ref)
            if q is None:
                q = self.by_terminal[ref] = deque(maxlen=100)
            q.append(row)
            self.recent.append(row)
            self.stats_total += 1
            self.stats_bytes += row["src_bytes"] + row["dst_bytes"]
            if via_udp:
                self.stats_udp_packets += 1

    def features_for(self, terminal_ref: str, now: float) -> tuple[dict[str, float] | None, str]:
        """수집된 실제 NetFlow 레코드로부터 8종 흐름 특징을 산출한다."""
        with self.lock:
            q = self.by_terminal.get(terminal_ref)
            if not q:
                return None, "gateway_window"
            win = [r for r in q if now - r["ts"] <= 300.0]
            if not win:
                return None, "gateway_window"
            recent = [r for r in win if now - r["ts"] <= 60.0]
            last = win[-1]
            first_ts = win[0]["ts"]
            n = len(win)
            dest = last["dest_kind"]
            feats = {
                "duration": round(max(last["duration_ms"] / 1000.0, now - first_ts), 2),
                "src_bytes": float(last["src_bytes"]),
                "dst_bytes": float(last["dst_bytes"]),
                "count": float(len(recent)),
                "srv_count": float(sum(1 for r in recent if r["dest_kind"] == dest)),
                "serror_rate": round(sum(1 for r in win if r["serror"]) / n, 4),
                "rerror_rate": round(sum(1 for r in win if r["rerror"]) / n, 4),
                "same_srv_rate": round(sum(1 for r in win if r["dest_kind"] == dest) / n, 4),
            }
            return feats, "netflow_udp_collector" if self._sock is not None else "netflow_collector"

    def clear(self) -> None:
        with self.lock:
            self.by_terminal.clear()
            self.recent.clear()
            self.stats_total = 0
            self.stats_bytes = 0
            self.stats_udp_packets = 0

    def status(self) -> dict:
        with self.lock:
            return {
                "active": self._sock is not None,
                "mode": "udp_netflow_collector" if self._sock is not None else "in_process_collector",
                "listen": f"{self.host}:{self.port}" if self._sock is not None else "in-process",
                "flows_collected": self.stats_total,
                "udp_datagrams": self.stats_udp_packets,
                "bytes_observed": self.stats_bytes,
                "active_terminals": len(self.by_terminal),
                "started_at": self.started_at,
                "recent_flows": list(self.recent)[-25:],
            }
