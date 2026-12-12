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


def compare_text(detok, input_ids: list[int], served: list[int], response: str, trailing: str = "none",
                 stop_ids: tuple[int, ...] | list[int] = ()) -> tuple[bool, int | None, int]:
    """증명 파일의 llm_response(글)와 서빙 출력 ID 를 토큰 단위로 맞댄다(팀 PC dptools compare, FR-DPV-04).

    verify 는 증명된 출력 토큰을 내주지 않으므로(가이드 부록 B) 증명 파일 머리의 llm_response 를 쓴다. detok(ids) 는 DeepProve
    detokenize 규칙(특수 토큰 빼고 앞 공백 하나 지움)이다. detok(입력 + 서빙 출력 앞 k 개)가 llm_response 의 앞부분인 가장 큰 k 가
    일치 길이이고 첫 불일치 위치다. 증명 쪽이 더 이어진 경우: Gemma 3(trailing=gemma)는 서빙 출력이 <end_of_turn>(106)으로 끝날
    때만 일치, 그 밖에는 서빙이 멈춤 토큰에서 멈춘 자리(마지막 토큰)를 첫 불일치로 본다. 반환 (일치, 첫 불일치, 일치 길이)."""
    ins, out = list(input_ids), list(served)
    full = detok(ins + out)
    if response == full:
        return True, None, len(out)
    if response.startswith(full):
        if trailing == "gemma" and out and out[-1] == GEMMA_END_OF_TURN:
            return True, None, len(out)
        at = len(out) - 1 if out and out[-1] in tuple(stop_ids) else len(out)
        return False, at, at
    k = 0
    for i in range(1, len(out) + 1):
        if not response.startswith(detok(ins + out[:i])):
            break
        k = i
    return False, k, k


def sample_code(*, verify_exit: int, prompt_match: bool, equal: bool, aux_equal: bool | None) -> str:
    """개별 코드 하나(분석서 8.5). 검증 실패·프롬프트 불일치는 A-VRF, 일치는 A-OK, 불일치는 보조 판정으로 A-QNT·A-MDL(없으면 A-UNK)."""
    if verify_exit != 0 or not prompt_match:
        return "A-VRF"
    if equal:
        return "A-OK"
    if aux_equal is None:
        return "A-UNK"
    return "A-QNT" if aux_equal else "A-MDL"
