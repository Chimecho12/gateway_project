"""토큰 단위 대조와 개별 코드 확정(FR-DPV-04, FR-DPC-01·02, 가이드 7-5·7-6). 팀 PC 꾸러미와 시험의 모의 팀 PC 가 같이 쓴다.

  compare(served, proven, trailing)  서빙 출력 ID 와 증명 출력 ID 를 토큰 단위로 맞댄다. 일치면 (True, None, 길이).
                                     trailing=gemma 이면 서빙 출력이 <end_of_turn>(106)으로 끝나고 증명 출력이 그 전체로 시작할 때만
                                     일치로 본다(증명 쪽이 106 뒤로 더 이어진 경우, Gemma 3 에 한한 좁은 규칙). GPT-2 는 완전 일치만.
  sample_code(...)                   verify 종료 코드·프롬프트 일치·대조·보조 판정(L 모드)으로 A-OK·A-QNT·A-MDL·A-VRF 를 정한다.
"""
from __future__ import annotations

GEMMA_END_OF_TURN = 106


def compare(served: list[int], proven: list[int], trailing: str = "none") -> tuple[bool, int | None, int]:
    n = 0
    for a, b in zip(served, proven):
        if a != b:
            break
        n += 1
    if n == len(served) == len(proven):
        return True, None, n
    if trailing == "gemma" and served and served[-1] == GEMMA_END_OF_TURN and n == len(served) and len(proven) > len(served):
        return True, None, n
    return False, n, n


def sample_code(*, verify_exit: int, prompt_match: bool, equal: bool, aux_equal: bool | None) -> str:
    """개별 코드 하나(분석서 8.5). 검증 실패·프롬프트 불일치는 A-VRF, 일치는 A-OK, 불일치는 보조 판정으로 A-QNT·A-MDL(없으면 A-UNK)."""
    if verify_exit != 0 or not prompt_match:
        return "A-VRF"
    if equal:
        return "A-OK"
    if aux_equal is None:
        return "A-UNK"
    return "A-QNT" if aux_equal else "A-MDL"
