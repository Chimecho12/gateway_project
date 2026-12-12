"""토큰화 공용 어댑터(FR-DPA-02·03). 노드 서빙·감사 묶음·모의 증명기가 같은 규칙으로 encode·decode 한다.

  adapt(tok)        transformers 토크나이저, tokenizers.Tokenizer, ToyTokenizer 를 같은 모양(encode·decode)으로 감싼다
  load(dir, sha)    tokenizer.json 을 고정 해시와 대조해 tokenizers 로 읽는다(선택 의존. 없으면 ImportError)
  detokenize        DeepProve 규칙: 특수 토큰을 빼고 되돌린 뒤 앞 공백 하나를 지운다
  left_truncate     앞쪽(오래된) 토큰을 버려 limit 개만 남긴다
  ToyTokenizer      모의 모델용(무거운 의존성 없음). 글자 하나가 토큰 하나이고, 정한 특수 토큰 글은 고정 ID 로 바뀐다.
                    실제 어휘와 겹치지 않게 글자 ID 는 TOY_BASE 위에 둔다. 되돌리기가 정확하다(왕복 보장)
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

TOY_BASE = 300_000


class TokenizerError(ValueError):
    pass


class ToyTokenizer:
    def __init__(self, specials: dict[str, int] | None = None, eos_id: int = 1) -> None:
        self.specials = dict(specials or {})
        self.by_id = {v: k for k, v in self.specials.items()}
        self.eos_token_id = eos_id
        names = sorted(self.specials, key=len, reverse=True)
        self._split = re.compile("(" + "|".join(re.escape(s) for s in names) + ")") if names else None

    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        parts = self._split.split(text) if self._split else [text]
        out: list[int] = []
        for p in parts:
            if p in self.specials:
                out.append(self.specials[p])
            else:
                out.extend(TOY_BASE + ord(c) for c in p)
        return out

    def decode(self, ids: list[int], skip_special_tokens: bool = False) -> str:
        out = []
        for i in ids:
            if i in self.by_id:
                if not skip_special_tokens:
                    out.append(self.by_id[i])
            elif i >= TOY_BASE:
                out.append(chr(i - TOY_BASE))
            elif i == self.eos_token_id:
                continue
            else:
                raise TokenizerError("모의 토크나이저가 모르는 ID")
        return "".join(out)


def toy_for(flavor: str) -> ToyTokenizer:
    """모의 모델의 맛(gpt2 | gemma3)에 맞춘 모의 토크나이저. 멈춤 토큰 ID 는 실제 모델과 같다(GPT-2 50256, Gemma 3 106·1)."""
    if flavor == "gemma3":
        return ToyTokenizer({"<bos>": 2, "<start_of_turn>": 105, "<end_of_turn>": 106, "<eos>": 1}, eos_id=1)
    return ToyTokenizer({"<|endoftext|>": 50256}, eos_id=50256)


class Adapter:
    """encode(text, add_special_tokens) → ID 목록, decode(ids, skip_special_tokens) → 글."""

    def __init__(self, tok) -> None:
        self.tok = tok
        self.kind = ("toy" if isinstance(tok, ToyTokenizer) else "tokenizers" if type(tok).__module__.startswith("tokenizers")
                     else "transformers")

    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        if self.kind == "toy":
            return self.tok.encode(text, add_special_tokens)
        if self.kind == "tokenizers":
            return list(self.tok.encode(text, add_special_tokens=add_special_tokens).ids)
        return list(self.tok(text, add_special_tokens=add_special_tokens)["input_ids"])

    def decode(self, ids: list[int], skip_special_tokens: bool = False) -> str:
        return self.tok.decode(list(ids), skip_special_tokens=skip_special_tokens)


def adapt(tok) -> Adapter:
    return tok if isinstance(tok, Adapter) else Adapter(tok)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(model_dir: Path, expected_sha256: str | None = None) -> Adapter:
    """tokenizer.json 을 읽는다. 고정 해시가 있으면 먼저 대조한다(다르면 TokenizerError)."""
    from tokenizers import Tokenizer  # 선택 의존(노드 이미지·팀 PC). 없으면 ImportError

    path = Path(model_dir) / "tokenizer.json"
    if expected_sha256 is not None and file_sha256(path) != expected_sha256:
        raise TokenizerError("tokenizer.json 해시가 고정값과 다르다")
    return Adapter(Tokenizer.from_file(str(path)))


def detokenize(tok, ids: list[int]) -> str:
    """DeepProve detokenize 규칙: 특수 토큰을 빼고 되돌린 뒤 앞 공백 하나를 지운다."""
    text = adapt(tok).decode(list(ids), skip_special_tokens=True)
    return text[1:] if text.startswith(" ") else text


def left_truncate(ids: list[int], limit: int) -> list[int]:
    return list(ids[-limit:]) if limit > 0 and len(ids) > limit else list(ids) if limit > 0 else []
