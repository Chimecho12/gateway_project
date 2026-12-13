"""감사 묶음 암호화(age-encryption.org/v1, X25519 수신자). 검증된 구현(pyrage, rage 의 Python 바인딩)만 쓴다.

수신자 파일(core/audit/xfer_recipients.txt)은 한 줄에 공개키 하나(age1...), # 로 시작하는 줄은 설명이다.
비밀 신원(AGE-SECRET-KEY-1...)은 팀 PC(또는 시험의 모의 팀 PC)에만 있고 게이트웨이에는 두지 않는다.
서명은 age 가 하지 않으므로 묶음 봉투를 Ed25519(AUDIT-EXPORT-01)로 먼저 서명한 뒤 암호화한다(묶음 안에 sample_id·request_ref
와 수신 대상 등록 ID 가 있어 다른 곳으로 다시 보내도 결과가 다른 표본에 붙지 않는다).
"""
from __future__ import annotations

from pathlib import Path

RECIPIENTS_FILE = "xfer_recipients.txt"


class AgeError(Exception):
    pass


def _lib():
    try:
        import pyrage
    except ImportError as exc:  # 선택 의존이 아니라 기본 의존(requirements.txt)이지만, 없으면 내보내기를 하지 않는다
        raise AgeError("pyrage 가 없다") from exc
    return pyrage


def read_recipients(path: Path) -> list[str]:
    if not Path(path).is_file():
        return []
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            if not line.startswith("age1"):
                raise AgeError("수신자 형식이 아니다")
            out.append(line)
    return out


def encrypt(data: bytes, recipients: list[str]) -> bytes:
    if not recipients:
        raise AgeError("수신자가 없다")
    lib = _lib()
    try:
        return lib.encrypt(data, [lib.x25519.Recipient.from_str(r) for r in recipients])
    except Exception as exc:  # pyrage 의 오류 종류는 판마다 다르다
        raise AgeError("암호화 실패") from exc


def decrypt(data: bytes, identities: list[str]) -> bytes:
    lib = _lib()
    try:
        return lib.decrypt(data, [lib.x25519.Identity.from_str(i) for i in identities])
    except Exception as exc:
        raise AgeError("복호화 실패") from exc


def generate_identity() -> tuple[str, str]:
    """(비밀 신원, 공개 수신자). 팀 PC 꾸러미·시험용."""
    lib = _lib()
    ident = lib.x25519.Identity.generate()
    return str(ident), str(ident.to_public())
