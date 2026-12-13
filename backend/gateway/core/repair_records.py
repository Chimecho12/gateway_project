"""중지된 core 의 봉인 저장소에서 검증된 사슬 뒤의 끊긴 행을 잘라낸다."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from backend.common.sealed import SealedError, StoreKey
from backend.gateway.core.records import VerdictStore, VerdictStoreLockError


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("store_key", type=Path)
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error("봉인 저장소 폴더가 없다")
    try:
        key = StoreKey.from_record(json.loads(args.store_key.read_text(encoding="utf-8")))
        with VerdictStore(args.directory, key, repair_tail=True):
            pass
    except VerdictStoreLockError as exc:
        parser.exit(1, f"복구 거부: {exc}\n")
    except (SealedError, OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.exit(1, "복구 거부: 저장소, 표식, 열쇠 또는 쓰기 상태를 확인한다\n")
    print("봉인 사슬 검증 및 끝줄 복구 완료")


if __name__ == "__main__":
    main()
