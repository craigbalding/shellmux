#!/usr/bin/env python3
"""Tiny authed HTTP tmux service for agent-friendly remote shell access.

Transport expectation: the client reaches this over a trusted network path
such as Tailscale. TLS is still enabled so intermediaries can tunnel the
connection without downgrading it.

Endpoints:
  POST   /sessions
         {"cwd": "/tmp", "env": {"FOO": "bar"}, "rows": 40, "cols": 120}
         -> {"session_id": "...", "cursor": 0, ...}

  GET    /sessions
         -> {"sessions": [...]}

  GET    /sessions/{id}
         -> {"session": {...}}

  POST   /sessions/{id}/write
         {"input": "pwd\n"}
         -> {"ok": true, "bytes_written": 4}

  POST   /sessions/{id}/read
         {"cursor": 0, "timeout": 5, "max_bytes": 65536}
         -> {"output": "...", "cursor": 123, "truncated": false, ...}

  POST   /sessions/{id}/run
         {"input": "make test\n", "cursor": 0, "timeout": 30, "quiesce_ms": 300}
         -> {"output": "...", "cursor": 456, "reason": "prompt", ...}

  POST   /sessions/{id}/signal
         {"signal": "INT"}
         -> {"ok": true}

  POST   /sessions/{id}/resize
         {"rows": 50, "cols": 160}
         -> {"ok": true}

  DELETE /sessions/{id}
         -> {"ok": true}

  GET    /sessions/{id}/stream?cursor=0&timeout=30&quiesce_ms=300
         -> text/event-stream with output/state events

Auth: Bearer token in Authorization header.
Token + cert/key live in ~/.shellmux/ (0600), auto-generated on first run.

Run under tmux:
  tmux new-session -d -s shellmux 'python3 ~/shellmux/shellmux.py 2>&1 | tee -a ~/.shellmux/server.log'
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import base64
from dataclasses import dataclass
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tempfile
import shlex


def _tailscale_ip() -> str:
    """Get the Tailscale IPv4 address (100.x.y.z)."""
    try:
        result = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        ip = result.stdout.strip()
        if ip and ip.startswith("100."):
            return ip
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    import re

    for cmd in (["ifconfig"], ["ip", "-4", "addr"]):
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        for match in re.findall(r"inet\s+(100\.\d+\.\d+\.\d+)", result.stdout):
            return match

    raise RuntimeError("Cannot determine Tailscale IP (no 100.x.y.z found on any interface)")


BIND_HOST = os.environ.get("SHELLMUX_HOST") or _tailscale_ip()
BIND_PORT = int(os.environ.get("SHELLMUX_PORT", "18022"))
SESSION_SHELL = os.environ.get("SHELLMUX_SHELL", "/bin/bash")
SESSION_IDLE_TIMEOUT = int(os.environ.get("SHELLMUX_IDLE_TIMEOUT", "3600"))
SESSION_MAX_BUFFER = int(os.environ.get("SHELLMUX_MAX_BUFFER", str(1024 * 1024)))
SESSION_SWEEP_INTERVAL = int(os.environ.get("SHELLMUX_SWEEP_INTERVAL", "30"))
_SECRETS_DIR = os.path.expanduser("~/.shellmux")
TOKEN_PATH = os.path.join(_SECRETS_DIR, "token")
CERT_PATH = os.path.join(_SECRETS_DIR, "cert.pem")
KEY_PATH = os.path.join(_SECRETS_DIR, "key.pem")
DEFAULT_ROWS = 24
DEFAULT_COLS = 80
DEFAULT_READ_TIMEOUT = 5.0
DEFAULT_MAX_READ = 65536
DEFAULT_RUN_TIMEOUT = 30.0
DEFAULT_QUIESCE_MS = 300
STREAM_POLL_INTERVAL = 0.25
STREAM_HEARTBEAT_INTERVAL = 10.0
PROMPT_RE = re.compile(r"(?m)(?:^|\r?\n)[^\r\n]*[#$>](?: |$)")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_POLL_INTERVAL = 0.1
WS_MAX_MESSAGE = 1024 * 1024
RUN_TIMEOUT_POLICIES = {"leave_running", "interrupt", "terminate"}


def _now() -> float:
    return time.time()


def _decode_bytes(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _shell_argv(shell: str, rcfile: str | None = None) -> list[str]:
    name = os.path.basename(shell)
    if name == "bash":
        argv = [shell, "--noprofile"]
        if rcfile:
            argv.extend(["--rcfile", rcfile])
        else:
            argv.append("--norc")
        return argv
    if name == "sh":
        return [shell, "--noprofile", "--norc"]
    return [shell]


def _ready_prompt_seen(output: str, prompt_re: re.Pattern[str]) -> bool:
    """Treat a prompt as 'ready' only after some command-roundtrip output."""
    return bool(prompt_re.search(output)) and ("\n" in output or "\r" in output)


def _last_prompt_text(text: str, prompt_re: re.Pattern[str]) -> str | None:
    matches = list(prompt_re.finditer(text))
    if not matches:
        return None
    return matches[-1].group(0).lstrip("\r\n").rstrip()


def _websocket_accept(key: str) -> str:
    digest = hashlib.sha1(f"{key}{WS_GUID}".encode()).digest()
    return base64.b64encode(digest).decode()


def _encode_ws_frame(opcode: int, payload: bytes = b"", *, fin: bool = True) -> bytes:
    first = (0x80 if fin else 0) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes([first, length])
    elif length <= 0xFFFF:
        header = bytes([first, 126]) + struct.pack("!H", length)
    else:
        header = bytes([first, 127]) + struct.pack("!Q", length)
    return header + payload


def _decode_ws_frames(buffer: bytearray) -> list[WebSocketFrame]:
    frames: list[WebSocketFrame] = []
    while True:
        if len(buffer) < 2:
            return frames
        first, second = buffer[0], buffer[1]
        fin = bool(first & 0x80)
        opcode = first & 0x0F
        masked = bool(second & 0x80)
        length = second & 0x7F
        index = 2
        if length == 126:
            if len(buffer) < index + 2:
                return frames
            length = struct.unpack("!H", buffer[index:index + 2])[0]
            index += 2
        elif length == 127:
            if len(buffer) < index + 8:
                return frames
            length = struct.unpack("!Q", buffer[index:index + 8])[0]
            index += 8
        if length > WS_MAX_MESSAGE:
            raise ValueError("websocket frame too large")
        if masked:
            if len(buffer) < index + 4:
                return frames
            mask = bytes(buffer[index:index + 4])
            index += 4
        else:
            mask = None
        if len(buffer) < index + length:
            return frames
        payload = bytes(buffer[index:index + length])
        del buffer[:index + length]
        if mask is not None:
            payload = bytes(value ^ mask[offset % 4] for offset, value in enumerate(payload))
        frames.append(WebSocketFrame(opcode=opcode, payload=payload, fin=fin))


def _bash_rcfile_contents() -> str:
    return """\
PS1='[shellmux]$ '
PROMPT_COMMAND=
unset PROMPT_COMMAND
bind 'set enable-bracketed-paste off' 2>/dev/null || true
__shellmux_run() {
  local payload="$1"
  local marker="$2"
  local rc
  printf '\\n__VPSEXEC_BEGIN_%s__\\n' "$marker"
  eval "$(printf '%s' "$payload" | base64 -d)"
  rc=$?
  printf '\\n__VPSEXEC_END_%s__:%s\\n' "$marker" "$rc"
}
"""


class SessionNotFound(KeyError):
    pass


@dataclass(frozen=True)
class ReadResult:
    output: str
    cursor: int
    truncated: bool
    eof: bool
    exit_code: int | None


@dataclass(frozen=True)
class WaitResult:
    output: str
    cursor: int
    truncated: bool
    eof: bool
    exit_code: int | None
    reason: str
    prompt_detected: bool
    quiescent: bool


@dataclass(frozen=True)
class WebSocketFrame:
    opcode: int
    payload: bytes
    fin: bool = True


@dataclass(frozen=True)
class MarkerRunResult:
    output: str
    cursor: int
    truncated: bool
    eof: bool
    exit_code: int | None
    marker: str


class TmuxSession:
    """One isolated tmux-backed shell session."""

    def __init__(
        self,
        session_id: str,
        shell: str,
        cwd: str | None,
        extra_env: dict[str, str] | None,
        rows: int,
        cols: int,
        max_buffer: int,
    ):
        self.session_id = session_id
        self.shell = shell
        self.cwd = cwd or os.path.expanduser("~")
        self.rows = rows
        self.cols = cols
        self.max_buffer = max_buffer
        self.created_at = _now()
        self.last_active_at = self.created_at
        self.last_read_at: float | None = None
        self.last_write_at: float | None = None
        self.last_output_at: float | None = None
        self._baseline_prompt: str | None = None
        self._closed = False
        self._lock = threading.RLock()
        self._rcfile_path: str | None = None
        self.helper_available = False
        self.username = getpass.getuser()
        self.hostname = socket.gethostname()
        self.term = os.environ.get("TERM", "xterm-256color")
        self.tmux_session_name = f"shellmux-{session_id[:12]}"
        transcript = tempfile.NamedTemporaryFile(
            prefix=f"shellmux-{session_id[:8]}-",
            suffix=".log",
            delete=False,
        )
        transcript.close()
        self.transcript_path = transcript.name

        if os.path.basename(shell) == "bash":
            rcfile = tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix="shellmux-",
                suffix=".bashrc",
                delete=False,
            )
            rcfile.write(_bash_rcfile_contents())
            rcfile.flush()
            rcfile.close()
            os.chmod(rcfile.name, 0o600)
            self._rcfile_path = rcfile.name
            self.helper_available = True

        env = {
            **os.environ,
            "TERM": os.environ.get("TERM", "xterm-256color"),
            "COLORTERM": os.environ.get("COLORTERM", "truecolor"),
        }
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})
        self.term = env.get("TERM", self.term)
        self.shell_argv = _shell_argv(shell, rcfile=self._rcfile_path)

        if not os.path.isdir(self.cwd):
            raise FileNotFoundError(self.cwd)

        command = shlex.join(
            ["env", *[f"{key}={value}" for key, value in env.items()], *self.shell_argv]
        )
        result = subprocess.run(
            [
                "tmux",
                "new-session",
                "-d",
                "-P",
                "-F",
                "#{session_name}\t#{pane_id}\t#{pane_pid}\t#{pane_tty}",
                "-s",
                self.tmux_session_name,
                "-x",
                str(cols),
                "-y",
                str(rows),
                "-c",
                self.cwd,
                command,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        session_name, pane_id, pane_pid, pane_tty = result.stdout.strip().split("\t", 3)
        self.tmux_session_name = session_name
        self.pane_id = pane_id
        self._initial_pane_pid = int(pane_pid)
        self.tty_name = pane_tty

        self._tmux(
            "pipe-pane",
            "-t",
            self.pane_id,
            "-o",
            f"cat >> {shlex.quote(self.transcript_path)}",
        )
        initial = ""
        deadline = _now() + 1.5
        while _now() < deadline:
            initial = self._tmux("capture-pane", "-p", "-t", self.pane_id, "-S", "-", "-E", "-").stdout
            self._baseline_prompt = _last_prompt_text(initial, PROMPT_RE)
            if self._baseline_prompt is not None:
                break
            time.sleep(0.05)
        if initial:
            with open(self.transcript_path, "wb") as handle:
                handle.write(initial.encode())
            self.last_output_at = _now()

    @property
    def pid(self) -> int:
        info = self._pane_info()
        if info is None:
            return self._initial_pane_pid
        return info["pane_pid"]

    def _touch(self) -> None:
        self.last_active_at = _now()

    def _tmux(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["tmux", *args],
            capture_output=True,
            text=True,
            check=True,
        )

    def _pane_info(self) -> dict[str, object] | None:
        if self._closed:
            return None
        try:
            result = self._tmux(
                "list-panes",
                "-t",
                self.tmux_session_name,
                "-F",
                "#{pane_id}\t#{pane_pid}\t#{pane_tty}\t#{pane_width}\t#{pane_height}\t"
                "#{pane_current_path}\t#{session_name}\t#{pane_dead}\t#{pane_dead_status}",
            )
        except subprocess.CalledProcessError:
            return None
        for line in result.stdout.splitlines():
            pane_id, pane_pid, pane_tty, pane_width, pane_height, pane_cwd, session_name, pane_dead, pane_dead_status = line.split("\t", 8)
            if pane_id != self.pane_id:
                continue
            return {
                "pane_id": pane_id,
                "pane_pid": int(pane_pid),
                "pane_tty": pane_tty,
                "pane_width": int(pane_width),
                "pane_height": int(pane_height),
                "pane_cwd": pane_cwd,
                "session_name": session_name,
                "pane_dead": pane_dead == "1",
                "pane_dead_status": int(pane_dead_status or "0"),
            }
        return None

    def _transcript_size(self) -> int:
        try:
            return os.path.getsize(self.transcript_path)
        except FileNotFoundError:
            return 0

    def _read_transcript(self, start: int, max_bytes: int | None = None) -> bytes:
        with open(self.transcript_path, "rb") as handle:
            handle.seek(start)
            return handle.read() if max_bytes is None else handle.read(max_bytes)

    def _tail_text(self, limit: int = 4096) -> str:
        size = self._transcript_size()
        if size <= 0:
            return ""
        start = max(0, size - limit)
        return _decode_bytes(self._read_transcript(start))

    def _prompt_detected_locked(self) -> bool:
        return self._current_prompt_locked() is not None

    def _current_prompt_locked(self) -> str | None:
        return _last_prompt_text(self._tail_text(), PROMPT_RE)

    def _prompt_matches_baseline_locked(self) -> bool | None:
        current_prompt = self._current_prompt_locked()
        if current_prompt is None or self._baseline_prompt is None:
            return None
        return current_prompt == self._baseline_prompt

    def _maybe_capture_baseline_prompt_locked(self) -> None:
        if self._baseline_prompt is not None:
            return
        current_prompt = self._current_prompt_locked()
        if current_prompt is not None:
            self._baseline_prompt = current_prompt

    def _quiescent_locked(self, quiesce_ms: int) -> bool:
        if self._closed:
            return True
        if self.last_output_at is None:
            try:
                self.last_output_at = os.path.getmtime(self.transcript_path)
            except FileNotFoundError:
                return False
        return (_now() - self.last_output_at) * 1000 >= max(quiesce_ms, 0)

    def _alive_locked(self) -> bool:
        info = self._pane_info()
        if info is None:
            return False
        return not info["pane_dead"]

    def info(self, quiesce_ms: int = DEFAULT_QUIESCE_MS) -> dict[str, object]:
        with self._lock:
            now = _now()
            info = self._pane_info()
            if info is not None:
                self.tty_name = str(info["pane_tty"])
                self.rows = int(info["pane_height"])
                self.cols = int(info["pane_width"])
                self.cwd = str(info["pane_cwd"])
                exit_code = int(info["pane_dead_status"]) if info["pane_dead"] else None
                pid = int(info["pane_pid"])
                try:
                    pgid = os.getpgid(pid)
                except ProcessLookupError:
                    pgid = None
                closed = self._closed or bool(info["pane_dead"])
                alive = not bool(info["pane_dead"])
            else:
                exit_code = None
                pid = self._initial_pane_pid
                pgid = None
                closed = True
                alive = False
            try:
                self.last_output_at = os.path.getmtime(self.transcript_path)
            except FileNotFoundError:
                pass
            cursor = self._transcript_size()
            self._maybe_capture_baseline_prompt_locked()
            current_prompt = self._current_prompt_locked()
            return {
                "session_id": self.session_id,
                "pid": pid,
                "pgid": pgid,
                "shell": self.shell,
                "shell_argv": self.shell_argv,
                "helper_available": self.helper_available,
                "backend": "tmux",
                "cwd": self.cwd,
                "rows": self.rows,
                "cols": self.cols,
                "tty_name": self.tty_name,
                "hostname": self.hostname,
                "username": self.username,
                "term": self.term,
                "created_at": self.created_at,
                "last_active_at": self.last_active_at,
                "last_read_at": self.last_read_at,
                "last_write_at": self.last_write_at,
                "last_output_at": self.last_output_at,
                "idle_seconds": now - self.last_active_at,
                "output_idle_seconds": None if self.last_output_at is None else now - self.last_output_at,
                "closed": closed,
                "alive": alive,
                "exit_code": exit_code,
                "cursor": cursor,
                "base_cursor": 0,
                "buffer_bytes": cursor,
                "prompt_detected": self._prompt_detected_locked(),
                "prompt_text": current_prompt,
                "prompt_baseline": self._baseline_prompt,
                "prompt_matches_baseline": self._prompt_matches_baseline_locked(),
                "quiescent": self._quiescent_locked(quiesce_ms),
                "recent_output_preview": self._tail_text(limit=256),
            }

    def read(self, cursor: int, timeout: float, max_bytes: int) -> ReadResult:
        deadline = _now() + max(timeout, 0.0)
        effective_cursor = max(cursor, 0)
        while True:
            size = self._transcript_size()
            if size > effective_cursor:
                break
            if not self._alive_locked() or self._closed:
                break
            remaining = deadline - _now()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 0.05))
        size = self._transcript_size()
        payload = self._read_transcript(effective_cursor, max_bytes)
        try:
            self.last_output_at = os.path.getmtime(self.transcript_path)
        except FileNotFoundError:
            pass
        self.last_read_at = _now()
        self._touch()
        cursor_out = effective_cursor + len(payload)
        alive = self._alive_locked()
        return ReadResult(
            output=_decode_bytes(payload),
            cursor=cursor_out,
            truncated=False,
            eof=(not alive or self._closed) and cursor_out >= size,
            exit_code=None if alive else self.info()["exit_code"],
        )

    def wait(
        self,
        cursor: int,
        timeout: float,
        max_bytes: int,
        quiesce_ms: int,
        prompt_regex: str | None = None,
    ) -> WaitResult:
        deadline = _now() + max(timeout, 0.0)
        prompt_re = re.compile(prompt_regex, re.MULTILINE) if prompt_regex else PROMPT_RE
        effective_cursor = max(cursor, 0)
        while True:
            size = self._transcript_size()
            available = size - effective_cursor
            payload = self._read_transcript(effective_cursor, max_bytes if available > 0 else 0)
            output = _decode_bytes(payload)
            with self._lock:
                self._maybe_capture_baseline_prompt_locked()
                current_prompt = _last_prompt_text(self._tail_text(), prompt_re)
                prompt_detected = current_prompt is not None
                prompt_matches_baseline = (
                    prompt_regex is not None
                    or self._baseline_prompt is None
                    or current_prompt is None
                    or current_prompt == self._baseline_prompt
                )
                quiescent = self._quiescent_locked(quiesce_ms)
            if available > 0 and quiescent:
                reason = "prompt" if prompt_matches_baseline and _ready_prompt_seen(output, prompt_re) else "quiescent"
                break
            if not self._alive_locked() or self._closed:
                reason = "eof"
                break
            remaining = deadline - _now()
            if remaining <= 0:
                reason = "timeout"
                break
            time.sleep(min(remaining, 0.05))
        payload = self._read_transcript(effective_cursor, max_bytes)
        output = _decode_bytes(payload)
        cursor_out = effective_cursor + len(payload)
        self.last_read_at = _now()
        self._touch()
        return WaitResult(
            output=output,
            cursor=cursor_out,
            truncated=False,
            eof=(not self._alive_locked() or self._closed) and cursor_out >= self._transcript_size(),
            exit_code=None if self._alive_locked() else self.info()["exit_code"],
            reason=reason,
            prompt_detected=_last_prompt_text(self._tail_text(), prompt_re) is not None,
            quiescent=self._quiescent_locked(quiesce_ms),
        )

    def run_with_markers(self, cursor: int, command: str, timeout: float) -> MarkerRunResult:
        if not self.helper_available:
            raise RuntimeError("marker run requires bash helper support")
        marker = secrets.token_urlsafe(12)
        payload = base64.b64encode(command.encode()).decode()
        begin_marker = f"__VPSEXEC_BEGIN_{marker}__"
        end_prefix = f"__VPSEXEC_END_{marker}__:"
        invocation = f"__shellmux_run '{payload}' '{marker}'\n"
        self.write(invocation)
        deadline = _now() + max(timeout, 0.0)
        effective_cursor = max(cursor, 0)
        while True:
            size = self._transcript_size()
            output = _decode_bytes(self._read_transcript(effective_cursor))
            end_index = output.find(end_prefix)
            if end_index != -1:
                begin_index = output.find(begin_marker)
                if begin_index == -1:
                    raise RuntimeError("marker run output truncated before begin marker")
                exit_line = output[end_index:].splitlines()[0]
                try:
                    exit_code = int(exit_line[len(end_prefix):].strip())
                except ValueError as exc:
                    raise RuntimeError(f"invalid marker exit line: {exit_line!r}") from exc
                body_start = begin_index + len(begin_marker)
                body = output[body_start:end_index]
                if body.startswith("\r\n"):
                    body = body[2:]
                elif body.startswith("\n"):
                    body = body[1:]
                if body.endswith("\r\n"):
                    body = body[:-2]
                elif body.endswith("\n"):
                    body = body[:-1]
                cursor_out = effective_cursor + len(output.encode())
                self.last_read_at = _now()
                self._touch()
                return MarkerRunResult(
                    output=body,
                    cursor=cursor_out,
                    truncated=False,
                    eof=(not self._alive_locked() or self._closed) and cursor_out >= size,
                    exit_code=exit_code,
                    marker=marker,
                )
            if not self._alive_locked() or self._closed:
                raise RuntimeError("session closed before marker completion")
            remaining = deadline - _now()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for marker completion")
            time.sleep(min(remaining, 0.05))

    def write(self, text: str) -> int:
        with self._lock:
            info = self._pane_info()
            if info is None:
                raise OSError("session is not attached to a live tmux pane")
            try:
                buffer_name = f"shellmux-{self.session_id[:8]}-{secrets.token_hex(4)}"
                self._tmux("set-buffer", "-b", buffer_name, "--", text)
                self._tmux("paste-buffer", "-d", "-b", buffer_name, "-t", str(info["pane_id"]))
            except subprocess.CalledProcessError as exc:
                raise OSError(exc.stderr.strip() or "tmux paste failed") from exc
            self.last_write_at = _now()
            self._touch()
            return len(text.encode())

    def resize(self, rows: int, cols: int) -> None:
        with self._lock:
            self._tmux("resize-window", "-t", self.tmux_session_name, "-x", str(cols), "-y", str(rows))
            self.rows = rows
            self.cols = cols
            self._touch()

    def send_signal(self, signum: int) -> None:
        with self._lock:
            pid = self.pid
            os.killpg(os.getpgid(pid), signum)
            self._touch()

    def idle_for(self) -> float:
        return _now() - self.last_active_at

    def close(self, force: bool = False) -> None:
        with self._lock:
            self._closed = True
            try:
                self._tmux("kill-session", "-t", self.tmux_session_name)
            except subprocess.CalledProcessError:
                pass
            if self._rcfile_path is not None:
                try:
                    os.unlink(self._rcfile_path)
                except FileNotFoundError:
                    pass
            try:
                os.unlink(self.transcript_path)
            except FileNotFoundError:
                pass


class SessionManager:
    def __init__(self, idle_timeout: int, max_buffer: int):
        self.idle_timeout = idle_timeout
        self.max_buffer = max_buffer
        self.sweep_interval = SESSION_SWEEP_INTERVAL
        self._sessions: dict[str, TmuxSession] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._janitor = threading.Thread(target=self._sweep_loop, daemon=True)
        self._janitor.start()

    def create(
        self,
        cwd: str | None,
        extra_env: dict[str, str] | None,
        rows: int,
        cols: int,
        shell: str,
    ) -> TmuxSession:
        session_id = secrets.token_urlsafe(18)
        session = TmuxSession(
            session_id=session_id,
            shell=shell,
            cwd=cwd,
            extra_env=extra_env,
            rows=rows,
            cols=cols,
            max_buffer=self.max_buffer,
        )
        with self._lock:
            self._sessions[session_id] = session
        return session

    def list_sessions(self) -> list[dict[str, object]]:
        with self._lock:
            sessions = list(self._sessions.values())
        return [session.info() for session in sessions]

    def get(self, session_id: str) -> TmuxSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise SessionNotFound(session_id)
        return session

    def delete(self, session_id: str, force: bool = False) -> None:
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is None:
            raise SessionNotFound(session_id)
        session.close(force=force)

    def _sweep_loop(self) -> None:
        while not self._stop.wait(self.sweep_interval):
            with self._lock:
                sessions = list(self._sessions.items())
            stale_ids = []
            for session_id, session in sessions:
                if session.info()["closed"]:
                    stale_ids.append(session_id)
                    continue
                if self.idle_timeout > 0 and session.idle_for() > self.idle_timeout:
                    stale_ids.append(session_id)
            for session_id in stale_ids:
                try:
                    self.delete(session_id, force=True)
                except SessionNotFound:
                    continue

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            session_ids = list(self._sessions)
        for session_id in session_ids:
            try:
                self.delete(session_id, force=True)
            except SessionNotFound:
                continue


def _ensure_secrets() -> str:
    os.makedirs(_SECRETS_DIR, mode=0o700, exist_ok=True)
    if not os.path.exists(TOKEN_PATH):
        with open(TOKEN_PATH, "w", encoding="utf-8") as f:
            f.write(secrets.token_urlsafe(32))
        os.chmod(TOKEN_PATH, 0o600)
    if not (os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH)):
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                KEY_PATH,
                "-out",
                CERT_PATH,
                "-days",
                "3650",
                "-nodes",
                "-subj",
                "/CN=shellmux",
            ],
            check=True,
            capture_output=True,
        )
        os.chmod(KEY_PATH, 0o600)
    with open(TOKEN_PATH, encoding="utf-8") as f:
        return f.read().strip()


class Handler(BaseHTTPRequestHandler):
    manager: SessionManager | None = None
    token: str | None = None

    def _auth(self) -> bool:
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        return secrets.compare_digest(header[len(prefix):], self.token)

    def _log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write(f"[{ts}] {msg}\n")
        sys.stderr.flush()

    @staticmethod
    def _indent(text: str, prefix: str = "    ") -> str:
        if not text:
            return f"{prefix}<empty>"
        return "\n".join(prefix + line for line in text.rstrip("\n").split("\n"))

    @staticmethod
    def _duration_ms(started_at: float) -> int:
        return int((_now() - started_at) * 1000)

    def _capabilities(self) -> dict[str, object]:
        return {
            "service": "shellmux",
            "protocol_version": 1,
            "auth": {
                "scheme": "bearer",
                "header": "Authorization: Bearer <token>",
                "token_path": TOKEN_PATH,
            },
            "preferred_modes": {
                "shell_commands": "run",
                "interactive_programs": "attach",
                "replay_or_polling": "read",
            },
            "features": {
                "backend": "tmux",
                "tmux_sessions": True,
                "marker_run": True,
                "websocket_attach": True,
                "sse_stream": True,
                "buffered_reads": True,
                "signals": True,
                "resize": True,
            },
            "endpoints": {
                "create_session": {"method": "POST", "path": "/sessions"},
                "list_sessions": {"method": "GET", "path": "/sessions"},
                "get_session": {"method": "GET", "path": "/sessions/{id}"},
                "write": {"method": "POST", "path": "/sessions/{id}/write"},
                "read": {"method": "POST", "path": "/sessions/{id}/read"},
                "run": {"method": "POST", "path": "/sessions/{id}/run"},
                "signal": {"method": "POST", "path": "/sessions/{id}/signal"},
                "resize": {"method": "POST", "path": "/sessions/{id}/resize"},
                "attach": {"method": "GET", "path": "/sessions/{id}/attach?cursor={cursor}"},
                "stream": {"method": "GET", "path": "/sessions/{id}/stream?cursor={cursor}&timeout={timeout}&quiesce_ms={quiesce_ms}"},
            },
            "run_contract": {
                "mode": "marker",
                "intended_for": "ordinary shell command execution",
                "not_for": ["repls", "tuis", "full-screen interactive programs"],
                "request": {
                    "input": "string",
                    "timeout": "number",
                    "cursor": "number",
                    "on_timeout": ["leave_running", "interrupt", "terminate"],
                },
                "response_fields": ["ok", "output", "cursor", "truncated", "eof", "exit_code", "reason", "marker"],
            },
            "attach_contract": {
                "transport": "websocket",
                "client_messages": {
                    "input": {"type": "input", "input": "string"},
                    "resize": {"type": "resize", "rows": "int", "cols": "int"},
                    "signal": {"type": "signal", "signal": "string|int"},
                    "ping": {"type": "ping"},
                },
                "server_messages": {
                    "session": {"type": "session"},
                    "ack": {"type": "ack"},
                    "output": {"type": "output"},
                    "state": {"type": "state"},
                    "exit": {"type": "exit"},
                    "error": {"type": "error"},
                    "pong": {"type": "pong"},
                },
            },
        }

    @staticmethod
    def _session_error_state(info: dict[str, object]) -> dict[str, object]:
        prompt_ready = bool(info.get("prompt_detected")) and info.get("prompt_matches_baseline") in (True, None)
        return {
            "session_id": info.get("session_id"),
            "cursor": info.get("cursor"),
            "alive": info.get("alive"),
            "closed": info.get("closed"),
            "exit_code": info.get("exit_code"),
            "session_busy": bool(info.get("alive")) and not (bool(info.get("quiescent")) and prompt_ready),
        }

    def _json_error(
        self,
        status: int,
        *,
        error: str,
        code: str,
        session: dict[str, object] | None = None,
        **extra: object,
    ) -> None:
        body: dict[str, object] = {"error": error, "code": code}
        if session is not None:
            body["session"] = session
        body.update(extra)
        self._json(status, body)

    def _json(self, status: int, obj: dict[str, object]) -> None:
        body = json.dumps(obj).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def _read_json_body(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode() if length else ""
        if not body:
            return {}
        return json.loads(body)

    def _path_parts(self) -> list[str]:
        return [part for part in urllib.parse.urlparse(self.path).path.split("/") if part]

    def _require_auth(self) -> bool:
        client = self.address_string()
        if self._auth():
            return True
        self._log(f"{client} 401 {self.path}")
        self._json_error(401, error="unauthorized", code="UNAUTHORIZED")
        return False

    def _resolve_session(self, session_id: str) -> TmuxSession | None:
        try:
            return self.manager.get(session_id)
        except SessionNotFound:
            self._json_error(404, error="session not found", code="SESSION_NOT_FOUND", session={"session_id": session_id})
            return None

    def _websocket_upgrade_request(self) -> tuple[bool, str | None]:
        if self.headers.get("Upgrade", "").lower() != "websocket":
            self._json_error(400, error="missing websocket upgrade", code="BAD_REQUEST")
            return False, None
        if "upgrade" not in self.headers.get("Connection", "").lower():
            self._json_error(400, error="missing websocket connection upgrade", code="BAD_REQUEST")
            return False, None
        if self.headers.get("Sec-WebSocket-Version") != "13":
            self._json_error(400, error="unsupported websocket version", code="BAD_REQUEST")
            return False, None
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self._json_error(400, error="missing websocket key", code="BAD_REQUEST")
            return False, None
        return True, key

    def _ws_send_json(self, msg_type: str, **payload: object) -> None:
        data = json.dumps({"type": msg_type, **payload}).encode()
        self.connection.sendall(_encode_ws_frame(0x1, data))

    def do_GET(self) -> None:
        parts = self._path_parts()
        if parts in ([], ["capabilities"]):
            self._json(200, self._capabilities())
            return
        if not self._require_auth():
            return
        client = self.address_string()
        if parts == ["sessions"]:
            sessions = self.manager.list_sessions()
            self._log(f"{client} GET /sessions count={len(sessions)}")
            self._json(200, {"sessions": sessions})
            return
        if len(parts) == 2 and parts[0] == "sessions":
            session = self._resolve_session(parts[1])
            if session is None:
                return
            info = session.info()
            self._log(f"{client} GET /sessions/{parts[1]} pid={info['pid']}")
            self._json(200, {"session": info})
            return
        if len(parts) == 3 and parts[0] == "sessions" and parts[2] == "stream":
            session = self._resolve_session(parts[1])
            if session is None:
                return
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                cursor = int(query.get("cursor", ["0"])[0])
                timeout = float(query.get("timeout", [str(DEFAULT_RUN_TIMEOUT)])[0])
                quiesce_ms = int(query.get("quiesce_ms", [str(DEFAULT_QUIESCE_MS)])[0])
                max_bytes = int(query.get("max_bytes", [str(DEFAULT_MAX_READ)])[0])
            except (TypeError, ValueError):
                self._json_error(400, error="cursor, timeout, quiesce_ms, and max_bytes must be numeric", code="BAD_REQUEST")
                return
            self._log(f"{client} GET /sessions/{parts[1]}/stream cursor={cursor} timeout={timeout}")
            self._stream_session(session, cursor=max(cursor, 0), timeout=max(timeout, 0.0), quiesce_ms=max(quiesce_ms, 0), max_bytes=max(1, max_bytes))
            return
        if len(parts) == 3 and parts[0] == "sessions" and parts[2] == "attach":
            session = self._resolve_session(parts[1])
            if session is None:
                return
            ok, key = self._websocket_upgrade_request()
            if not ok:
                return
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                cursor = int(query.get("cursor", [str(session.info()["cursor"])])[0])
            except (TypeError, ValueError):
                self._json_error(400, error="cursor must be numeric", code="BAD_REQUEST")
                return
            self._log(f"{client} GET /sessions/{parts[1]}/attach cursor={cursor}")
            self._attach_websocket(session, cursor=max(cursor, 0), key=key)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._require_auth():
            return
        client = self.address_string()
        try:
            data = self._read_json_body()
        except json.JSONDecodeError:
            self._log(f"{client} 400 {self.path} invalid-json")
            self._json_error(400, error="invalid json", code="BAD_REQUEST")
            return

        parts = self._path_parts()
        if parts == ["sessions"]:
            cwd = data.get("cwd")
            env = data.get("env")
            shell = data.get("shell") or SESSION_SHELL
            try:
                rows = int(data.get("rows", DEFAULT_ROWS))
                cols = int(data.get("cols", DEFAULT_COLS))
            except (TypeError, ValueError):
                self._json_error(400, error="rows and cols must be integers", code="BAD_REQUEST")
                return
            if cwd is not None and not isinstance(cwd, str):
                self._json_error(400, error="cwd must be a string", code="BAD_REQUEST")
                return
            if env is not None and not isinstance(env, dict):
                self._json_error(400, error="env must be an object", code="BAD_REQUEST")
                return
            if not isinstance(shell, str) or not shell:
                self._json_error(400, error="shell must be a non-empty string", code="BAD_REQUEST")
                return
            try:
                session = self.manager.create(
                    cwd=cwd,
                    extra_env=env,
                    rows=max(rows, 1),
                    cols=max(cols, 1),
                    shell=shell,
                )
            except FileNotFoundError as exc:
                self._json_error(400, error=f"invalid cwd or shell: {exc}", code="BAD_REQUEST")
                return
            except OSError as exc:
                self._log(f"{client} 503 /sessions tmux-unavailable errno={exc.errno} error={exc}")
                self._json_error(503, error=f"tmux unavailable: {exc}", code="TMUX_UNAVAILABLE")
                return
            info = session.info()
            self._log(
                f"{client} POST /sessions id={session.session_id} pid={info['pid']} cwd={info['cwd']}"
            )
            self._json(201, {"session_id": session.session_id, **info})
            return

        if len(parts) != 3 or parts[0] != "sessions":
            self._json_error(404, error="not found", code="NOT_FOUND")
            return

        session = self._resolve_session(parts[1])
        if session is None:
            return

        action = parts[2]
        if action == "write":
            text = data.get("input")
            if not isinstance(text, str):
                self._json_error(400, error="input must be a string", code="BAD_REQUEST")
                return
            self._log(f"{client} POST /sessions/{parts[1]}/write input:\n{self._indent(text)}")
            try:
                count = session.write(text)
            except OSError as exc:
                self._json_error(409, error=f"session not writable: {exc}", code="SESSION_NOT_WRITABLE", session=self._session_error_state(session.info()))
                return
            self._log(f"{client} POST /sessions/{parts[1]}/write bytes={count}")
            self._json(200, {"ok": True, "bytes_written": count})
            return

        if action == "read":
            try:
                cursor = int(data.get("cursor", 0))
                timeout = float(data.get("timeout", DEFAULT_READ_TIMEOUT))
                max_bytes = int(data.get("max_bytes", DEFAULT_MAX_READ))
            except (TypeError, ValueError):
                self._json_error(400, error="cursor, timeout, and max_bytes must be numeric", code="BAD_REQUEST")
                return
            result = session.read(
                cursor=max(cursor, 0),
                timeout=max(timeout, 0.0),
                max_bytes=max(1, max_bytes),
            )
            self._json(
                200,
                {
                    "output": result.output,
                    "cursor": result.cursor,
                    "truncated": result.truncated,
                    "eof": result.eof,
                    "exit_code": result.exit_code,
                },
            )
            return

        if action == "run":
            text = data.get("input")
            if not isinstance(text, str):
                self._json_error(400, error="input must be a string", code="BAD_REQUEST")
                return
            try:
                timeout = float(data.get("timeout", DEFAULT_RUN_TIMEOUT))
            except (TypeError, ValueError):
                self._json_error(400, error="timeout must be numeric", code="BAD_REQUEST")
                return
            on_timeout = data.get("on_timeout", "leave_running")
            if not isinstance(on_timeout, str) or on_timeout not in RUN_TIMEOUT_POLICIES:
                self._json_error(
                    400,
                    error="on_timeout must be one of leave_running, interrupt, or terminate",
                    code="BAD_REQUEST",
                )
                return
            raw_cursor = data.get("cursor")
            if raw_cursor is None:
                cursor = int(session.info()["cursor"])
            else:
                try:
                    cursor = int(raw_cursor)
                except (TypeError, ValueError):
                    self._json_error(400, error="cursor must be numeric", code="BAD_REQUEST")
                    return
            started_at = _now()
            self._log(
                f"{client} POST /sessions/{parts[1]}/run on_timeout={on_timeout} input:\n{self._indent(text)}"
            )
            try:
                result = session.run_with_markers(
                    cursor=max(cursor, 0),
                    command=text,
                    timeout=max(timeout, 0.0),
                )
            except TimeoutError as exc:
                timeout_signal = None
                timeout_action = "leave_running"
                if on_timeout == "interrupt":
                    timeout_signal = signal.SIGINT
                    timeout_action = "interrupted"
                elif on_timeout == "terminate":
                    timeout_signal = signal.SIGTERM
                    timeout_action = "terminated"
                if timeout_signal is not None:
                    try:
                        session.send_signal(timeout_signal)
                    except (ProcessLookupError, OSError):
                        timeout_action = f"{timeout_action}_failed"
                info = session.info()
                self._log(
                    f"{client} POST /sessions/{parts[1]}/run timeout action={timeout_action} "
                    f"dur={self._duration_ms(started_at)}ms"
                )
                self._json_error(
                    408,
                    error=str(exc),
                    code="RUN_TIMEOUT",
                    session=self._session_error_state(info),
                    on_timeout=on_timeout,
                    timeout_action=timeout_action,
                )
                return
            except RuntimeError as exc:
                info = session.info()
                self._log(
                    f"{client} POST /sessions/{parts[1]}/run error={exc!r} dur={self._duration_ms(started_at)}ms"
                )
                self._json_error(
                    409,
                    error=str(exc),
                    code="RUN_FAILED",
                    session=self._session_error_state(info),
                )
                return
            except OSError as exc:
                info = session.info()
                self._log(
                    f"{client} POST /sessions/{parts[1]}/run error={exc!r} dur={self._duration_ms(started_at)}ms"
                )
                self._json_error(
                    409,
                    error=f"session not writable: {exc}",
                    code="SESSION_NOT_WRITABLE",
                    session=self._session_error_state(info),
                )
                return
            self._log(
                f"{client} POST /sessions/{parts[1]}/run marker={result.marker} rc={result.exit_code} "
                f"dur={self._duration_ms(started_at)}ms cursor={result.cursor} output:\n"
                f"{self._indent(result.output)}"
            )
            self._json(
                200,
                {
                    "ok": True,
                    "output": result.output,
                    "cursor": result.cursor,
                    "truncated": result.truncated,
                    "eof": result.eof,
                    "exit_code": result.exit_code,
                    "reason": "marker",
                    "marker": result.marker,
                },
            )
            return

        if action == "signal":
            raw_signal = data.get("signal", "INT")
            if isinstance(raw_signal, int):
                signum = raw_signal
            elif isinstance(raw_signal, str):
                normalized = raw_signal.upper()
                if not normalized.startswith("SIG"):
                    normalized = f"SIG{normalized}"
                signum = getattr(signal, normalized, None)
            else:
                signum = None
            if not isinstance(signum, int):
                self._json_error(400, error="invalid signal", code="INVALID_SIGNAL", session=self._session_error_state(session.info()))
                return
            try:
                session.send_signal(signum)
            except ProcessLookupError:
                self._json_error(409, error="session process already exited", code="SESSION_NOT_RUNNING", session=self._session_error_state(session.info()))
                return
            self._log(f"{client} POST /sessions/{parts[1]}/signal signum={signum}")
            self._json(200, {"ok": True})
            return

        if action == "resize":
            try:
                rows = int(data.get("rows", DEFAULT_ROWS))
                cols = int(data.get("cols", DEFAULT_COLS))
            except (TypeError, ValueError):
                self._json_error(400, error="rows and cols must be integers", code="BAD_REQUEST")
                return
            session.resize(max(rows, 1), max(cols, 1))
            self._log(f"{client} POST /sessions/{parts[1]}/resize rows={rows} cols={cols}")
            self._json(200, {"ok": True})
            return

        self._json_error(404, error="not found", code="NOT_FOUND")

    def do_DELETE(self) -> None:
        if not self._require_auth():
            return
        client = self.address_string()
        parts = self._path_parts()
        if len(parts) == 2 and parts[0] == "sessions":
            try:
                self.manager.delete(parts[1], force=True)
            except SessionNotFound:
                self._json_error(404, error="session not found", code="SESSION_NOT_FOUND", session={"session_id": parts[1]})
                return
            self._log(f"{client} DELETE /sessions/{parts[1]}")
            self._json(200, {"ok": True})
            return
        self._json_error(404, error="not found", code="NOT_FOUND")

    def log_message(self, format: str, *args: object) -> None:
        return

    def _sse_event(self, event: str, data: dict[str, object]) -> None:
        payload = json.dumps(data)
        self.wfile.write(f"event: {event}\n".encode())
        for line in payload.splitlines():
            self.wfile.write(f"data: {line}\n".encode())
        self.wfile.write(b"\n")
        self.wfile.flush()

    def _attach_websocket(self, session: TmuxSession, cursor: int, key: str) -> None:
        recv_buffer = bytearray()
        pending_state = False
        streamed_output = ""
        try:
            self.close_connection = True
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", _websocket_accept(key))
            self.end_headers()
            self.connection.settimeout(WS_POLL_INTERVAL)
            self._ws_send_json("session", session=session.info(), cursor=cursor)

            initial = session.read(cursor=cursor, timeout=0.0, max_bytes=DEFAULT_MAX_READ)
            if initial.output or initial.truncated:
                cursor = initial.cursor
                pending_state = True
                streamed_output += initial.output
                self._ws_send_json(
                    "output",
                    output=initial.output,
                    cursor=initial.cursor,
                    truncated=initial.truncated,
                    eof=initial.eof,
                    exit_code=initial.exit_code,
                )
            if initial.eof:
                self._ws_send_json("exit", cursor=cursor, exit_code=initial.exit_code)
                self.connection.sendall(_encode_ws_frame(0x8))
                return

            while True:
                try:
                    chunk = self.connection.recv(65536)
                    if not chunk:
                        break
                    recv_buffer.extend(chunk)
                    frames = _decode_ws_frames(recv_buffer)
                except TimeoutError:
                    frames = []
                except ssl.SSLWantReadError:
                    frames = []
                except OSError:
                    break

                for frame in frames:
                    if frame.opcode == 0x8:
                        self.connection.sendall(_encode_ws_frame(0x8, frame.payload))
                        return
                    if frame.opcode == 0x9:
                        self.connection.sendall(_encode_ws_frame(0xA, frame.payload))
                        continue
                    if frame.opcode == 0xA:
                        continue
                    if frame.opcode != 0x1 or not frame.fin:
                        self._ws_send_json("error", error="unsupported websocket frame")
                        self.connection.sendall(_encode_ws_frame(0x8, struct.pack("!H", 1003)))
                        return
                    try:
                        message = json.loads(frame.payload.decode())
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        self._ws_send_json("error", error="invalid websocket json")
                        continue
                    if not isinstance(message, dict):
                        self._ws_send_json("error", error="websocket message must be an object")
                        continue
                    msg_type = message.get("type")
                    try:
                        if msg_type == "input":
                            text = message.get("input")
                            if not isinstance(text, str):
                                raise ValueError("input must be a string")
                            self._log(f"ws /sessions/{session.session_id}/attach input:\n{self._indent(text)}")
                            bytes_written = session.write(text)
                            pending_state = False
                            streamed_output = ""
                            self._ws_send_json("ack", action="input", bytes_written=bytes_written)
                        elif msg_type == "resize":
                            rows = int(message.get("rows", DEFAULT_ROWS))
                            cols = int(message.get("cols", DEFAULT_COLS))
                            self._log(
                                f"ws /sessions/{session.session_id}/attach resize rows={rows} cols={cols}"
                            )
                            session.resize(max(rows, 1), max(cols, 1))
                            self._ws_send_json("state", reason="resize", session=session.info())
                        elif msg_type == "signal":
                            raw_signal = message.get("signal", "INT")
                            if isinstance(raw_signal, int):
                                signum = raw_signal
                            elif isinstance(raw_signal, str):
                                normalized = raw_signal.upper()
                                if not normalized.startswith("SIG"):
                                    normalized = f"SIG{normalized}"
                                signum = getattr(signal, normalized, None)
                            else:
                                signum = None
                            if not isinstance(signum, int):
                                raise ValueError("invalid signal")
                            self._log(
                                f"ws /sessions/{session.session_id}/attach signal signum={signum}"
                            )
                            session.send_signal(signum)
                            self._ws_send_json("state", reason="signal", signum=signum, session=session.info())
                        elif msg_type == "ping":
                            self._ws_send_json("pong", ts=_now())
                        else:
                            self._ws_send_json("error", error="unknown websocket message type")
                    except (ValueError, TypeError) as exc:
                        self._ws_send_json("error", error=str(exc))
                    except (OSError, ProcessLookupError) as exc:
                        self._ws_send_json("error", error=str(exc))

                result = session.read(cursor=cursor, timeout=0.0, max_bytes=DEFAULT_MAX_READ)
                if result.output or result.truncated:
                    cursor = result.cursor
                    pending_state = True
                    streamed_output += result.output
                    if len(streamed_output) > 8192:
                        streamed_output = streamed_output[-8192:]
                    self._log(
                        f"ws /sessions/{session.session_id}/attach output cursor={result.cursor}:\n"
                        f"{self._indent(result.output)}"
                    )
                    self._ws_send_json(
                        "output",
                        output=result.output,
                        cursor=result.cursor,
                        truncated=result.truncated,
                        eof=result.eof,
                        exit_code=result.exit_code,
                    )
                info = session.info(quiesce_ms=DEFAULT_QUIESCE_MS)
                prompt_matches_baseline = info.get("prompt_matches_baseline") in (True, None)
                prompt_ready = bool(info.get("prompt_text")) and prompt_matches_baseline
                if pending_state and info["quiescent"] and info["last_output_at"] is not None:
                    reason = "prompt" if prompt_ready or (prompt_matches_baseline and _ready_prompt_seen(streamed_output, PROMPT_RE)) else "quiescent"
                    self._log(
                        f"ws /sessions/{session.session_id}/attach state reason={reason} cursor={cursor}"
                    )
                    self._ws_send_json("state", reason=reason, cursor=cursor, session=info)
                    pending_state = False
                    streamed_output = ""
                if result.eof:
                    self._log(
                        f"ws /sessions/{session.session_id}/attach exit rc={result.exit_code} cursor={result.cursor}"
                    )
                    self._ws_send_json("exit", cursor=result.cursor, exit_code=result.exit_code)
                    self.connection.sendall(_encode_ws_frame(0x8))
                    return
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _stream_session(
        self,
        session: TmuxSession,
        cursor: int,
        timeout: float,
        quiesce_ms: int,
        max_bytes: int,
    ) -> None:
        deadline = _now() + timeout
        last_sent_at = _now()
        saw_output = False
        streamed_output = ""
        try:
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self._sse_event("session", {"session": session.info(), "cursor": cursor})
            while True:
                remaining = deadline - _now()
                if remaining <= 0:
                    self._sse_event("done", {"reason": "timeout", "cursor": cursor})
                    return
                result = session.read(
                    cursor=cursor,
                    timeout=min(STREAM_POLL_INTERVAL, max(remaining, 0.0)),
                    max_bytes=max_bytes,
                )
                if result.output or result.truncated:
                    cursor = result.cursor
                    saw_output = True
                    streamed_output += result.output
                    if len(streamed_output) > 8192:
                        streamed_output = streamed_output[-8192:]
                    self._sse_event(
                        "output",
                        {
                            "output": result.output,
                            "cursor": result.cursor,
                            "truncated": result.truncated,
                            "eof": result.eof,
                            "exit_code": result.exit_code,
                        },
                    )
                    last_sent_at = _now()
                info = session.info(quiesce_ms=quiesce_ms)
                prompt_matches_baseline = info.get("prompt_matches_baseline") in (True, None)
                prompt_ready = bool(info.get("prompt_text")) and prompt_matches_baseline
                if saw_output and info["quiescent"] and info["last_output_at"] is not None:
                    reason = "prompt" if prompt_ready or (prompt_matches_baseline and _ready_prompt_seen(streamed_output, PROMPT_RE)) else "quiescent"
                    self._sse_event("state", {"reason": reason, "cursor": cursor, "session": info})
                    return
                if result.eof:
                    self._sse_event("done", {"reason": "eof", "cursor": cursor, "exit_code": result.exit_code})
                    return
                if _now() - last_sent_at >= STREAM_HEARTBEAT_INTERVAL:
                    self._sse_event("heartbeat", {"cursor": cursor})
                    last_sent_at = _now()
        except BrokenPipeError:
            return


def main() -> None:
    token = _ensure_secrets()
    Handler.token = token
    Handler.manager = SessionManager(
        idle_timeout=SESSION_IDLE_TIMEOUT,
        max_buffer=SESSION_MAX_BUFFER,
    )
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_PATH, KEY_PATH)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"shellmux listening on https://{BIND_HOST}:{BIND_PORT}")
    print(f"token at {TOKEN_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", file=sys.stderr)
    finally:
        Handler.manager.shutdown()


if __name__ == "__main__":
    main()
