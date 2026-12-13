"""프로세스 간 파일 잠금과 원자적 교체.

open_exclusive_directory_lock 은 운영체제가 보유하는 배타 잠금을 파일 핸들에 연결한다.
작은 상태 파일에 쓰는 FileLock 은 잠금 파일에 소유 표식(무작위 토큰·PID·호스트·시각)을 쓴다.
  - 잠금을 오래(stale 초) 놓지 않은 소유자가 있으면 기다리던 쪽이 회수한다. 회수는 잠금 파일을 이름을 바꿔 치운 뒤
    다시 만드는 방식이라 두 대기자가 함께 회수해도 한쪽만 이긴다.
  - 회수당한 느린 소유자는 교체 직전에 still_held() 로 자기 토큰이 잠금 파일에 남아 있는지 확인하고, 아니면
    LockLost 를 낸다(오래 걸린 쓰기가 새 쓰기의 결과를 덮어쓰지 않는다, R1-L7).
  - 놓을 때는 자기 토큰일 때만 잠금 파일을 지운다.
교체는 임시 파일에 쓰고 fsync 한 뒤 os.replace 한다.
"""
from __future__ import annotations

import errno
import json
import os
import secrets
import socket
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Callable, Iterator


class FileLockBusy(OSError):
    """다른 프로세스가 배타 잠금을 보유한다."""


class FileLockPlatformError(OSError):
    """다른 운영체제의 파일 잠금을 공유할 수 없다."""


def open_exclusive_directory_lock(lock_dir: Path) -> BinaryIO:
    """같은 잠금 환경에서 파일이 열려 있는 동안 배타 잠금을 유지한다."""
    platform = "windows" if os.name == "nt" else "posix"
    # Docker Desktop의 공유 마운트는 Windows와 Linux의 파일 잠금을 서로 전달하지 않는다.
    # 표식이 든 디렉터리를 한 번에 게시해 최초 개방이 겹치거나 도중에 중단되어도 빈 표식이 남지 않는다.
    if not lock_dir.exists():
        with tempfile.TemporaryDirectory(dir=lock_dir.parent, prefix=".lock-") as temporary:
            prepared = Path(temporary) / lock_dir.name
            prepared.mkdir()
            (prepared / platform).touch()
            try:
                prepared.rename(lock_dir)
            except OSError:
                if not lock_dir.is_dir():
                    raise
    path = lock_dir / platform
    if not path.is_file():
        raise FileLockPlatformError("저장소의 파일 잠금 환경이 다르다")
    handle = path.open("r+b")
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException as exc:
        handle.close()
        if isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EAGAIN):
            raise FileLockBusy("배타 잠금이 사용 중이다") from None
        raise
    # 파일을 지우면 다른 프로세스가 같은 이름의 새 파일을 잠글 수 있다.
    return handle


def close_exclusive_directory_lock(handle: BinaryIO) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        handle.close()


class LockLost(RuntimeError):
    """잠금을 회수당했다. 쓰기를 버린다(호출자는 실패로 닫는다)."""


class FileLock:
    def __init__(self, path: Path, *, timeout: float = 5.0, stale: float = 30.0) -> None:
        self.lock_path = path.with_name(path.name + ".lock")
        self.timeout = timeout
        self.stale = stale
        self.token = secrets.token_hex(16)

    def _owner(self) -> str | None:
        try:
            return json.loads(self.lock_path.read_text(encoding="utf-8")).get("token")
        except (OSError, ValueError, AttributeError):
            return None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        mark = json.dumps({"token": self.token, "pid": os.getpid(), "host": socket.gethostname(), "at": time.time()}).encode("utf-8")
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                self._reclaim_if_stale()
                if time.monotonic() > deadline:
                    raise TimeoutError("상태 파일 잠금 시간 초과") from None
                time.sleep(0.02)
                continue
            try:
                os.write(fd, mark)
                os.fsync(fd)
            finally:
                os.close(fd)
            return

    def _reclaim_if_stale(self) -> None:
        try:
            age = time.time() - self.lock_path.stat().st_mtime
        except FileNotFoundError:
            return
        if age <= self.stale:
            return
        grave = self.lock_path.with_name(f"{self.lock_path.name}.stale-{secrets.token_hex(4)}")
        try:
            os.replace(self.lock_path, grave)  # 이름 바꾸기는 한쪽만 성공한다
        except FileNotFoundError:
            return
        grave.unlink(missing_ok=True)

    def still_held(self) -> bool:
        return self._owner() == self.token

    def release(self) -> None:
        if self.still_held():
            self.lock_path.unlink(missing_ok=True)


@contextmanager
def locked(path: Path, *, timeout: float = 5.0, stale: float = 30.0) -> Iterator[FileLock]:
    lock = FileLock(path, timeout=timeout, stale=stale)
    lock.acquire()
    try:
        yield lock
    finally:
        lock.release()


def sync_directory(path: Path) -> None:
    if os.name == "nt":  # Windows 에서는 일반 파일 디스크립터로 디렉터리를 열 수 없다.
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes, *, still_held: Callable[[], bool] | None = None, durable: bool = False) -> None:
    """임시 파일에 쓰고 fsync 한 뒤 바꿔 넣는다. still_held 가 거짓이면 바꿔 넣지 않고 LockLost."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if still_held is not None and not still_held():
            raise LockLost("잠금을 회수당해 쓰기를 버린다")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if durable:
        sync_directory(path.parent)
