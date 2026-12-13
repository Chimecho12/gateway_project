"""Oblivious HTTP(RFC 9458) 요청·응답 캡슐.

보내는 쪽(게이트웨이 송신부)은 노드의 공개 키 설정으로 요청을 봉인하고,
받는 쪽(노드)은 비밀키로 연다. 중간의 릴레이는 내용을 볼 수 없고, 한 바이트라도 바꾸면 여는 데 실패한다.
암호 묶음: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM (RFC 9458 부록 A와 같다).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKeyPair

KEM_ID, KDF_ID, AEAD_ID = 0x0020, 0x0001, 0x0001
NPK, NK, NN = 32, 16, 12
REQUEST_LABEL = b"message/bhttp request"
RESPONSE_LABEL = b"message/bhttp response"
MEDIA_REQUEST = "message/ohttp-req"
MEDIA_RESPONSE = "message/ohttp-res"

_SUITE = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES128_GCM)


class OhttpError(Exception):
    pass


def generate_keypair() -> tuple[bytes, bytes]:
    """(비밀키, 공개키) 원시 바이트."""
    sk = X25519PrivateKey.generate()
    return (
        sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
    )


def public_from_private(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_config(key_id: int, public_key: bytes) -> bytes:
    return bytes([key_id]) + KEM_ID.to_bytes(2, "big") + public_key + (4).to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")


def parse_key_config(config: bytes) -> tuple[int, bytes]:
    if len(config) != 1 + 2 + NPK + 2 + 4 or int.from_bytes(config[1:3], "big") != KEM_ID:
        raise OhttpError("지원하지 않는 키 설정")
    if config[-4:] != KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big"):
        raise OhttpError("지원하지 않는 암호 묶음")
    return config[0], config[3 : 3 + NPK]


def _header(key_id: int) -> bytes:
    return bytes([key_id]) + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")


def _response_keys(enc: bytes, response_nonce: bytes, secret: bytes) -> tuple[bytes, bytes]:
    h = hmac.HMAC(enc + response_nonce, hashes.SHA256())
    h.update(secret)
    prk = h.finalize()
    key = HKDFExpand(hashes.SHA256(), NK, b"key").derive(prk)
    nonce = HKDFExpand(hashes.SHA256(), NN, b"nonce").derive(prk)
    return key, nonce


@dataclass
class ClientContext:
    """요청을 봉인한 쪽이 응답을 열 때 쓰는 값."""

    enc: bytes
    secret: bytes

    def open_response(self, enc_response: bytes) -> bytes:
        size = max(NN, NK)
        if len(enc_response) < size + 16:
            raise OhttpError("응답 캡슐이 너무 짧음")
        response_nonce, ct = enc_response[:size], enc_response[size:]
        key, nonce = _response_keys(self.enc, response_nonce, self.secret)
        try:
            return AESGCM(key).decrypt(nonce, ct, b"")
        except Exception as exc:
            raise OhttpError("응답 캡슐을 열 수 없음(변조 또는 키 불일치)") from exc


def seal_request(config: bytes, request: bytes, _ephemeral_sk: bytes | None = None) -> tuple[bytes, ClientContext]:
    key_id, pk = parse_key_config(config)
    hdr = _header(key_id)
    kem = _SUITE.kem
    eks = None
    if _ephemeral_sk is not None:  # 시험 벡터 재현용
        eks = KEMKeyPair(kem.deserialize_private_key(_ephemeral_sk), kem.deserialize_public_key(public_from_private(_ephemeral_sk)))
    enc, ctx = _SUITE.create_sender_context(kem.deserialize_public_key(pk), info=REQUEST_LABEL + b"\x00" + hdr, eks=eks)
    ct = ctx.seal(request, aad=b"")
    return hdr + enc + ct, ClientContext(enc, ctx.export(RESPONSE_LABEL, NK))


@dataclass
class ServerContext:
    enc: bytes
    secret: bytes

    def seal_response(self, response: bytes, _response_nonce: bytes | None = None) -> bytes:
        response_nonce = _response_nonce or os.urandom(max(NN, NK))
        key, nonce = _response_keys(self.enc, response_nonce, self.secret)
        return response_nonce + AESGCM(key).encrypt(nonce, response, b"")


def open_request(key_id: int, private_key: bytes, enc_request: bytes) -> tuple[bytes, ServerContext]:
    hdr = _header(key_id)
    if len(enc_request) < len(hdr) + NPK + 16 or enc_request[: len(hdr)] != hdr:
        raise OhttpError("요청 캡슐 머리말 불일치")
    enc, ct = enc_request[len(hdr) : len(hdr) + NPK], enc_request[len(hdr) + NPK :]
    try:
        ctx = _SUITE.create_recipient_context(enc, _SUITE.kem.deserialize_private_key(private_key), info=REQUEST_LABEL + b"\x00" + hdr)
        request = ctx.open(ct, aad=b"")
    except Exception as exc:
        raise OhttpError("요청 캡슐을 열 수 없음(변조 또는 키 불일치)") from exc
    return request, ServerContext(enc, ctx.export(RESPONSE_LABEL, NK))


def encode_key_configs(configs: list[bytes]) -> bytes:
    """application/ohttp-keys(RFC 9458 3.2절): 키 설정마다 2바이트 길이를 앞에 붙여 잇는다."""
    out = b""
    for c in configs:
        if not 0 < len(c) < 0x10000:
            raise OhttpError("키 설정 길이 오류")
        out += len(c).to_bytes(2, "big") + c
    return out


def decode_key_configs(data: bytes) -> list[bytes]:
    """application/ohttp-keys 를 키 설정 목록으로. 잘렸거나 지원하지 않는 설정이 있으면 OhttpError."""
    out, pos = [], 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise OhttpError("키 설정 목록이 잘림")
        size = int.from_bytes(data[pos : pos + 2], "big")
        config = data[pos + 2 : pos + 2 + size]
        if size == 0 or len(config) != size:
            raise OhttpError("키 설정 목록이 잘림")
        parse_key_config(config)
        out.append(config)
        pos += 2 + size
    if not out:
        raise OhttpError("키 설정 없음")
    return out


def request_key_id(enc_request: bytes) -> int:
    """요청 캡슐 머리말의 key_id(노드가 어느 비밀키로 열지 고른다)."""
    if not enc_request:
        raise OhttpError("빈 요청 캡슐")
    return enc_request[0]
