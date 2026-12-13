"""검사 범위표(정의서 부록 10, DR-SCH-09) 적재.

config/dlp_scope/scope.yaml 의 8행(item) x 5열(target) 표를 읽어, 규칙과 대상마다
어떤 강도(결정·경보·차단·끔)로 적용할지 알려 준다. 기관이 정하지 않은 빈칸(status: default)을
쓴 판정은 응답의 defaults_used 에 "항목@대상"으로 남긴다.
"""
from __future__ import annotations

import fnmatch
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml

from backend.common.schema import check as schema_check

ITEMS = ("LABEL_CHECK", "LAW_ID", "SEC_MARK", "REG_FP", "AGY_WORD", "PII", "RISK", "AGY_ID")
TARGETS = ("free_text", "slot", "attachment_rag", "history", "response")
DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "dlp_scope" / "scope.yaml"

# 구성요소 종류 → 범위표 열
KIND_TARGET = {"free_text": "free_text", "slot": "slot", "document": "attachment_rag", "rag_chunk": "attachment_rag", "history": "history"}


class ScopeError(Exception):
    """범위표 형식 오류. dlp-svc 는 기동하지 않는다."""


@dataclass(frozen=True)
class Cell:
    item: str
    target: str
    status: str  # default | filled | fixed | na
    apply: str  # decisive | advisory | block | off
    threshold: int | None
    basis: str

    @property
    def key(self) -> str:
        return f"{self.item}@{self.target}"


class Scope:
    def __init__(self, version: str, approved_by: str, item_rules: dict[str, tuple[str, ...]], cells: dict[tuple[str, str], Cell]) -> None:
        self.version = version
        self.approved_by = approved_by
        self._item_rules = item_rules
        self._cells = cells

    @property
    def cells(self) -> dict[tuple[str, str], Cell]:
        """범위표 칸 전체(읽기 전용 사본). 화면(w2-dev-c)이 표를 그릴 때 쓴다."""
        return dict(self._cells)

    def item_of(self, rule_id: str) -> str | None:
        for item in ITEMS:
            if any(fnmatch.fnmatchcase(rule_id, pat) for pat in self._item_rules.get(item, ())):
                return item
        return None

    def cell(self, item: str, target: str) -> Cell:
        return self._cells[(item, target)]

    def cell_for_rule(self, rule_id: str, target: str) -> Cell | None:
        item = self.item_of(rule_id)
        return None if item is None else self._cells[(item, target)]

    def counts(self) -> dict[str, int]:
        c = Counter(cell.status for cell in self._cells.values())
        return {"blank": c["default"] + c["filled"], "default": c["default"], "filled": c["filled"], "fixed": c["fixed"], "na": c["na"]}


def load_scope(path: Path = DEFAULT_PATH) -> Scope:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"범위표를 읽지 못함: {type(exc).__name__}") from exc
    try:
        schema_check("dlp_scope", raw)
    except ValueError as exc:
        raise ScopeError(str(exc)) from exc
    item_rules = {it["item"]: tuple(it["rules"]) for it in raw["items"]}
    if set(item_rules) != set(ITEMS):
        raise ScopeError("범위표 행(item)이 8개가 아님")
    cells: dict[tuple[str, str], Cell] = {}
    for c in raw["cells"]:
        key = (c["item"], c["target"])
        if key in cells:
            raise ScopeError(f"중복 칸: {c['item']}@{c['target']}")
        if c["status"] == "na" and c["apply"] != "off":
            raise ScopeError(f"해당 없음 칸은 off 여야 함: {c['item']}@{c['target']}")
        cells[key] = Cell(c["item"], c["target"], c["status"], c["apply"], c.get("threshold"), c["basis"])
    if len(cells) != len(ITEMS) * len(TARGETS):
        raise ScopeError("범위표 칸 수가 40이 아님")
    return Scope(str(raw["scope_version"]), raw["approved_by"], item_rules, cells)
