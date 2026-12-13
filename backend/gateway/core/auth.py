"""사용자 토큰 검증(FR-GW-03). 구현은 backend.common.oidc 로 옮겼다(core·control 공용, NFR-MAI-02)."""
from __future__ import annotations

from backend.common.oidc import REQUIRED_CLAIMS, AuthError, OidcConfig, Principal, TokenVerifier

__all__ = ["REQUIRED_CLAIMS", "AuthError", "OidcConfig", "Principal", "TokenVerifier"]
