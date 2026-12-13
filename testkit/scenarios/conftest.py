"""시험 모음 공통 설정. 이 모음은 시험 조립이므로 시험 전용 경로(관리 PC 도구의 자동 2인 승인 등)를 여는
N2SF_LAB_ONLY=1 을 켠다(W4 A-H2, lab.config.lab_only). 그 값이 꺼진 때의 거부는 각 시험이 monkeypatch.delenv 로 확인한다."""
from __future__ import annotations

import os

import pytest

# 기존 계약 시험은 SDPN 없는 판정을 기준으로 한다. SDPN 은 test_sdpn.py 가 따로 본다
os.environ.setdefault("N2SF_SDPN", "0")


@pytest.fixture(autouse=True)
def _lab_only_assembly(monkeypatch):
    monkeypatch.setenv("N2SF_LAB_ONLY", "1")
