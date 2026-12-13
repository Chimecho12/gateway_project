"""Binary HTTP(RFC 9292) 길이 지정 형식의 최소 구현.

OHTTP(RFC 9458)는 캡슐 안에 HTTP 메시지를 Binary HTTP로 담는다.
이 모듈은 요청·응답 한 건을 바이트로 바꾸고 되돌리는 데 필요한 부분만 구현한다.
패딩(RFC 9292 3.8절, FR-ENC-08): 메시지 끝(뒷부분 필드 구역 다음)에 0 바이트를 덧붙일 수 있다. pad 는 길이를
구간 크기의 배수로 맞추고, 푸는 쪽은 뒷부분 필드 구역을 읽은 뒤 남은 바이트가 모두 0 이어야 받는다(아니면 BhttpError).
"""
from __future__ import annotations

from dataclasses import dataclass, field


class BhttpError(Exception):
    pass


def encode_varint(n: int) -> bytes:
    if n < 0x40:
        return n.to_bytes(1, "big")
    if n < 0x4000:
        return (n | 0x4000).to_bytes(2, "big")
    if n < 0x40000000:
        return (n | 0x80000000).to_bytes(4, "big")
    if n < 0x4000000000000000:
        return (n | 0xC000000000000000).to_bytes(8, "big")
    raise BhttpError("varint 범위 초과")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def done(self) -> bool:
        return self._pos >= len(self._data)

    def take(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise BhttpError("메시지가 잘림")
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def varint(self) -> int:
        first = self.take(1)[0]
        size = 1 << (first >> 6)
        value = first & 0x3F
        for b in self.take(size - 1):
            value = (value << 8) | b
        return value

    def chunk(self) -> bytes:
        return self.take(self.varint())


def _lp(data: bytes) -> bytes:
    return encode_varint(len(data)) + data


def _fields(headers: list[tuple[str, str]]) -> bytes:
    body = b"".join(_lp(k.lower().encode("ascii")) + _lp(v.encode("utf-8")) for k, v in headers)
    return _lp(body)


def pad(message: bytes, bucket: int) -> bytes:
    """메시지 끝에 0 바이트를 붙여 길이를 bucket 의 배수로 맞춘다(bucket <= 0 이면 그대로). 뒷부분 필드 구역이 있어야 한다."""
    if bucket <= 0:
        return message
    return message + b"\x00" * (-len(message) % bucket)


def _end(r: _Reader) -> None:
    """내용 뒤: 뒷부분 필드 구역(있으면)을 건너뛰고 남은 패딩이 모두 0 인지 본다."""
    if r.done():
        return
    _read_fields(r)
    rest = r.take(len(r._data) - r._pos)
    if rest.strip(b"\x00"):
        raise BhttpError("패딩에 0 이 아닌 바이트")


def _read_fields(r: _Reader) -> list[tuple[str, str]]:
    if r.done():
        return []
    section = _Reader(r.chunk())
    out = []
    while not section.done():
        out.append((section.chunk().decode("ascii"), section.chunk().decode("utf-8")))
    return out


@dataclass
class Request:
    method: str
    scheme: str
    authority: str
    path: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    content: bytes = b""

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k == name.lower()), None)


@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    content: bytes = b""

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k == name.lower()), None)


def encode_request(req: Request) -> bytes:
    out = encode_varint(0) + _lp(req.method.encode()) + _lp(req.scheme.encode()) + _lp(req.authority.encode()) + _lp(req.path.encode())
    if not req.headers and not req.content:
        return out  # 빈 뒷부분은 생략할 수 있다(RFC 9292 3.8절)
    return out + _fields(req.headers) + _lp(req.content) + encode_varint(0)


def decode_request(data: bytes) -> Request:
    r = _Reader(data)
    if r.varint() != 0:
        raise BhttpError("길이 지정 요청이 아님")
    method, scheme, authority, path = (r.chunk().decode() for _ in range(4))
    headers = _read_fields(r)
    content = b"" if r.done() else r.chunk()
    _end(r)
    return Request(method, scheme, authority, path, headers, content)


def encode_response(resp: Response) -> bytes:
    out = encode_varint(1) + encode_varint(resp.status)
    if not resp.headers and not resp.content:
        return out
    return out + _fields(resp.headers) + _lp(resp.content) + encode_varint(0)


def decode_response(data: bytes) -> Response:
    r = _Reader(data)
    if r.varint() != 1:
        raise BhttpError("길이 지정 응답이 아님")
    status = r.varint()
    while 100 <= status < 200:  # 정보성 응답은 건너뛴다
        _read_fields(r)
        status = r.varint()
    headers = _read_fields(r)
    content = b"" if r.done() else r.chunk()
    _end(r)
    return Response(status, headers, content)
