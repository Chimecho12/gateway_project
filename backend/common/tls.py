"""단말 상호 인증(mTLS, FR-GW-02)의 시험 인증 기관·인증서·폐기 목록과 TLS 문맥.

시험 CA(ECDSA P-256)가 단말 인증서(클라이언트 인증, CN = 단말 ID, OU = n2sf-terminal)와 서버 인증서(core·에이전트 수신)를
발급하고 폐기 목록(CRL)을 서명한다. 자체 암호는 만들지 않는다(cryptography 의 x509, 표준 ssl).

TLS 층(ssl): 서버는 TLS 1.2 이상, 클라이언트 인증서 필수(CERT_REQUIRED)이고 시험 CA 로 사슬·유효기간을 본다.
폐기 확인은 응용 층(DeviceVerifier)이 한다: CA 서명을 확인한 CRL 만 쓰고, next_update 가 지났으면 모든 단말을 거부한다.
폐기 목록 파일이 바뀌면 재기동 없이 다시 읽는다. TLS 층에서 CRL 로 끊으면 판정 기록·B-AUT 코드 없이 연결만 끊기므로
폐기된 단말의 요청을 B-AUT 로 기록하려고 응용 층에서 막는다(분석서 B-AUT 정의, CRT-01 의 CRL 확인은 이 층에서 지킨다).
인증서 신원(CN)은 단말 ID 원값이다. 기록·텔레메트리·화면에는 기관 HMAC 참조값(terminal_ref)만 쓴다.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import re
import ssl
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEVICE_OU = "n2sf-terminal"
TERMINAL_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{2,63}$")
CA_DAYS, LEAF_DAYS, CRL_DAYS = 3650, 825, 400
CA_FILE, CRL_FILE = "ca.pem", "crl.pem"
SERVER_CERT, SERVER_KEY = "server.pem", "server.key"
DEVICE_CERT, DEVICE_KEY = "device.pem", "device.key"


class DeviceAuthError(Exception):
    """단말 인증서 확인 실패. reason: missing | invalid | revoked | crl. terminal_id 는 CA 가 서명한 인증서에서만 읽는다."""

    def __init__(self, reason: str, terminal_id: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.terminal_id = terminal_id


@dataclass(frozen=True)
class DeviceIdentity:
    terminal_id: str
    cert_sha256: str  # 인증서 DER 의 SHA-256(단말 상태 보고와 요청 인증서가 같은지 맞대 본다)


@dataclass(frozen=True)
class Issued:
    cert_pem: bytes
    key_pem: bytes
    serial: int


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _usage(*, sign: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=not sign, content_commitment=False, key_encipherment=False, data_encipherment=False,
                         key_agreement=False, key_cert_sign=sign, crl_sign=sign, encipher_only=False, decipher_only=False)


def make_ca(common_name: str = "N2SF Lab Terminal CA") -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "N2SF Lab"), x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = _now()
    serial = x509.random_serial_number()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(serial)
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_usage(sign=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return Issued(_cert_pem(cert), _key_pem(key), serial)


def load_ca(cert_pem: bytes, key_pem: bytes) -> Issued:
    return Issued(cert_pem, key_pem, x509.load_pem_x509_certificate(cert_pem).serial_number)


def _ca_parts(ca: Issued) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    cert = x509.load_pem_x509_certificate(ca.cert_pem)
    key = serialization.load_pem_private_key(ca.key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("시험 CA 열쇠 형식 오류")
    return cert, key


def _leaf(ca: Issued, subject: x509.Name, usage: x509.ObjectIdentifier, san: list[x509.GeneralName] | None, days: int) -> Issued:
    ca_cert, ca_key = _ca_parts(ca)
    key = ec.generate_private_key(ec.SECP256R1())
    now = _now()
    serial = x509.random_serial_number()
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(serial)
               .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(_usage(sign=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return Issued(_cert_pem(builder.sign(ca_key, hashes.SHA256())), _key_pem(key), serial)


def issue_device(ca: Issued, terminal_id: str, days: int = LEAF_DAYS) -> Issued:
    """단말 인증서(클라이언트 인증 전용). CN = 단말 ID, OU = n2sf-terminal."""
    if not TERMINAL_ID_RE.match(terminal_id):
        raise ValueError("단말 ID 형식 오류")
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "N2SF Lab"),
                         x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, DEVICE_OU),
                         x509.NameAttribute(NameOID.COMMON_NAME, terminal_id)])
    return _leaf(ca, subject, ExtendedKeyUsageOID.CLIENT_AUTH, None, days)


def issue_server(ca: Issued, common_name: str, dns: tuple[str, ...], ips: tuple[str, ...] = (), days: int = LEAF_DAYS) -> Issued:
    """서버 인증서(서버 인증 전용). 클라이언트는 주소의 이름·IP 가 SAN 에 있어야 받는다(호스트 이름 확인)."""
    san: list[x509.GeneralName] = [x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "N2SF Lab"), x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return _leaf(ca, subject, ExtendedKeyUsageOID.SERVER_AUTH, san, days)


def make_crl(ca: Issued, revoked: list[int] | tuple[int, ...] = (), days: int = CRL_DAYS) -> bytes:
    """폐기 목록(PEM). revoked 는 폐기한 인증서 일련번호."""
    ca_cert, ca_key = _ca_parts(ca)
    now = _now()
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject).last_update(now - dt.timedelta(minutes=5))
               .next_update(now + dt.timedelta(days=days))
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    for serial in sorted(set(revoked)):
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now - dt.timedelta(minutes=1)).build())
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def serial_of(cert_pem: bytes) -> int:
    return x509.load_pem_x509_certificate(cert_pem).serial_number


def subject_cn(cert_pem: bytes) -> str:
    attrs = x509.load_pem_x509_certificate(cert_pem).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else ""


def write_pem(path: Path, data: bytes, *, secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if secret and os.name != "nt":
        path.chmod(0o600)


# TLS 문맥 -------------------------------------------------------------------------


def server_context(tls_dir: Path, *, require_client: bool = True) -> ssl.SSLContext:
    """서버 TLS 문맥: TLS 1.2 이상, 클라이언트 인증서 필수(시험 CA 사슬·유효기간). 폐기는 DeviceVerifier 가 본다."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(tls_dir / SERVER_CERT), str(tls_dir / SERVER_KEY))
    ctx.load_verify_locations(cafile=str(tls_dir / CA_FILE))
    ctx.verify_mode = ssl.CERT_REQUIRED if require_client else ssl.CERT_NONE
    return ctx


def client_context(ca_file: Path, cert_file: Path | None = None, key_file: Path | None = None) -> ssl.SSLContext:
    """클라이언트 TLS 문맥: 서버 인증서를 시험 CA 와 호스트 이름으로 확인하고, 단말 인증서를 낸다."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_file is not None:
        ctx.load_cert_chain(str(cert_file), str(key_file) if key_file else None)
    return ctx


def pem_from_der(der: bytes) -> str:
    return ssl.DER_cert_to_PEM_cert(der)


# 응용 층 확인 ------------------------------------------------------------------------


class DeviceVerifier:
    """TLS 층을 지나온 단말 인증서를 다시 본다: 시험 CA 서명, 유효기간, 클라이언트 인증 용도·OU, CN 형식, CRL(서명·신선도·폐기).

    CRL 파일은 수정 시각·크기가 바뀌면 다시 읽는다(재기동 없이 폐기 반영). 읽지 못하거나 서명·신선도가 맞지 않으면
    모든 단말을 거부한다(reason crl, 실패 시 닫힘)."""

    def __init__(self, tls_dir: Path, clock=None) -> None:
        self.ca = x509.load_pem_x509_certificate((tls_dir / CA_FILE).read_bytes())
        self.crl_path = tls_dir / CRL_FILE
        self._clock = clock or _now
        self._lock = threading.Lock()
        self._crl_stat: tuple[int, int] | None = None
        self._revoked: frozenset[int] | None = None
        self._next_update: dt.datetime | None = None

    def _load_crl(self) -> None:
        try:
            st = self.crl_path.stat()
            stat = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._crl_stat, self._revoked, self._next_update = None, None, None
            return
        if stat == self._crl_stat and self._revoked is not None:
            return
        try:
            crl = x509.load_pem_x509_crl(self.crl_path.read_bytes())
            ok = crl.issuer == self.ca.subject and crl.is_signature_valid(self.ca.public_key())  # type: ignore[arg-type]
        except (OSError, ValueError, TypeError):
            ok, crl = False, None
        if not ok or crl is None:
            self._crl_stat, self._revoked, self._next_update = stat, None, None
            return
        self._crl_stat = stat
        self._revoked = frozenset(r.serial_number for r in crl)
        self._next_update = crl.next_update_utc

    def crl_status(self) -> dict:
        with self._lock:
            self._load_crl()
            fresh = self._next_update is not None and self._next_update > self._clock()
            return {"loaded": self._revoked is not None, "fresh": fresh, "revoked": len(self._revoked or ())}

    def verify_pem(self, pem: str | bytes | None) -> DeviceIdentity:
        if not pem:
            raise DeviceAuthError("missing")
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii") if isinstance(pem, str) else pem)
            algorithm = cert.signature_hash_algorithm
            if algorithm is None:
                raise ValueError("서명 해시 없음")
            self.ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algorithm))  # type: ignore[call-arg, arg-type]
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise DeviceAuthError("invalid") from exc
        if cert.issuer != self.ca.subject:
            raise DeviceAuthError("invalid")
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ou = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        terminal_id = str(cn[0].value) if cn else ""
        named = terminal_id if TERMINAL_ID_RE.match(terminal_id) else None
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            eku = None
        now = self._clock()
        if (named is None or not ou or str(ou[0].value) != DEVICE_OU or eku is None or ExtendedKeyUsageOID.CLIENT_AUTH not in eku
                or not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise DeviceAuthError("invalid", named)
        with self._lock:
            self._load_crl()
            if self._revoked is None or self._next_update is None or self._next_update <= now:
                raise DeviceAuthError("crl", named)
            if cert.serial_number in self._revoked:
                raise DeviceAuthError("revoked", named)
        return DeviceIdentity(named, cert.fingerprint(hashes.SHA256()).hex())
