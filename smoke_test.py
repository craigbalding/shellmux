#!/usr/bin/env python3
"""Small end-to-end smoke test for a running shellmux server."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default="https://127.0.0.1:18022",
        help="Server base URL. Default: %(default)s",
    )
    parser.add_argument(
        "--token-file",
        default=str(Path.home() / ".shellmux" / "token"),
        help="Bearer token file. Default: %(default)s",
    )
    parser.add_argument(
        "--cwd",
        default="/tmp",
        help="Working directory for the created shell session. Default: %(default)s",
    )
    parser.add_argument(
        "--verify-tls",
        action="store_true",
        help="Verify the server certificate instead of using an insecure TLS context.",
    )
    return parser


class Client:
    def __init__(self, base_url: str, token: str, verify_tls: bool):
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        self.context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()

    def request(self, method: str, path: str, payload: dict[str, object] | None = None) -> dict[str, object]:
        body = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            method=method,
            headers=self.headers,
        )
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=15) as resp:
                data = json.loads(resp.read().decode())
                return {"status": resp.status, "body": data}
        except urllib.error.HTTPError as exc:
            data = json.loads(exc.read().decode())
            return {"status": exc.code, "body": data}

    def read_stream(self, path: str) -> str:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            headers={
                "Authorization": self.headers["Authorization"],
                "Accept": "text/event-stream",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, context=self.context, timeout=20) as resp:
            return b"".join(resp.readlines()).decode()


class WebSocketClient:
    def __init__(self, base_url: str, token: str, verify_tls: bool):
        parsed = urllib.parse.urlparse(base_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.scheme = parsed.scheme
        self.token = token
        self.context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
        self.sock: ssl.SSLSocket | socket.socket | None = None
        self._buffer = bytearray()

    def connect(self, path: str) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=10)
        if self.scheme == "https":
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Authorization: Bearer {self.token}\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self.sock.sendall(request.encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise AssertionError("websocket handshake failed")
            response += chunk
        header_bytes, remainder = response.split(b"\r\n\r\n", 1)
        header_text = header_bytes.decode()
        if remainder:
            self._buffer.extend(remainder)
        _assert("101 Switching Protocols" in header_text, f"unexpected websocket handshake response: {header_text!r}")
        expected_accept = base64.b64encode(
            hashlib.sha1(f"{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encode()).digest()
        ).decode()
        _assert(expected_accept in header_text, "websocket accept header mismatch")

    def send_json(self, obj: dict[str, object]) -> None:
        payload = json.dumps(obj).encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(value ^ mask[offset % 4] for offset, value in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_json(self, timeout: float = 5) -> dict[str, object]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            frame = self._recv_frame(timeout=max(deadline - time.time(), 0.1))
            if frame is None:
                continue
            opcode, payload = frame
            if opcode == 0x1:
                return json.loads(payload.decode())
            if opcode == 0x8:
                raise AssertionError("websocket closed before expected message")
            if opcode == 0x9:
                self.sock.sendall(b"\x8a\x00")
        raise AssertionError("timed out waiting for websocket message")

    def _recv_frame(self, timeout: float) -> tuple[int, bytes] | None:
        self.sock.settimeout(timeout)
        while True:
            frame = self._try_parse_frame()
            if frame is not None:
                return frame
            try:
                chunk = self.sock.recv(4096)
            except TimeoutError:
                return None
            if not chunk:
                return None
            self._buffer.extend(chunk)

    def _try_parse_frame(self) -> tuple[int, bytes] | None:
        if len(self._buffer) < 2:
            return None
        first, second = self._buffer[0], self._buffer[1]
        opcode = first & 0x0F
        length = second & 0x7F
        index = 2
        if length == 126:
            if len(self._buffer) < index + 2:
                return None
            length = struct.unpack("!H", self._buffer[index:index + 2])[0]
            index += 2
        elif length == 127:
            if len(self._buffer) < index + 8:
                return None
            length = struct.unpack("!Q", self._buffer[index:index + 8])[0]
            index += 8
        if len(self._buffer) < index + length:
            return None
        payload = bytes(self._buffer[index:index + length])
        del self._buffer[:index + length]
        return opcode, payload

    def close(self) -> None:
        if self.sock is None:
            return
        try:
            self.sock.sendall(b"\x88\x00")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _read_until(
    client: Client,
    session_id: str,
    cursor: int,
    needle: str,
    timeout: float,
) -> tuple[str, int]:
    deadline = time.time() + timeout
    chunks: list[str] = []
    while time.time() < deadline:
        response = client.request(
            "POST",
            f"/sessions/{session_id}/read",
            {"cursor": cursor, "timeout": 1, "max_bytes": 65536},
        )
        body = response["body"]
        output = body["output"]
        if output:
            chunks.append(output)
        cursor = body["cursor"]
        joined = "".join(chunks)
        if needle in joined:
            return joined, cursor
    raise AssertionError(f"did not observe expected output: {needle!r}")


def main() -> int:
    args = _parser().parse_args()
    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    client = Client(args.base_url, token, args.verify_tls)
    ws_client = WebSocketClient(args.base_url, token, args.verify_tls)
    session_id = None

    try:
        with urllib.request.urlopen(f"{args.base_url}/capabilities", context=client.context, timeout=10) as resp:
            capabilities = json.loads(resp.read().decode())
        _assert(capabilities["service"] == "shellmux", "capabilities service id mismatch")
        _assert(capabilities["preferred_modes"]["shell_commands"] == "run", "capabilities shell mode mismatch")
        _assert(capabilities["features"]["backend"] == "tmux", "capabilities backend mismatch")
        _assert(capabilities["features"]["websocket_attach"] is True, "capabilities missing websocket attach")
        _assert(
            capabilities["run_contract"]["request"]["on_timeout"] == ["leave_running", "interrupt", "terminate"],
            "capabilities missing run timeout policy contract",
        )
        print("[ok] capabilities endpoint is self-describing")

        created = client.request(
            "POST",
            "/sessions",
            {"cwd": args.cwd, "rows": 30, "cols": 100},
        )
        _assert(created["status"] == 201, "session creation did not return 201")
        session = created["body"]
        session_id = session["session_id"]
        print(f"[ok] created session {session_id}")

        listed = client.request("GET", "/sessions")
        _assert(listed["status"] == 200, "listing sessions did not return 200")
        _assert(
            any(item["session_id"] == session_id for item in listed["body"]["sessions"]),
            "created session missing from session list",
        )
        print("[ok] session appears in GET /sessions")

        info = client.request("GET", f"/sessions/{session_id}")
        body = info["body"]["session"]
        for key in (
            "hostname",
            "username",
            "tty_name",
            "shell_argv",
            "buffer_bytes",
            "alive",
            "prompt_text",
            "prompt_baseline",
            "prompt_matches_baseline",
        ):
            _assert(key in body, f"expected metadata key {key!r} in session info")
        _assert(body["prompt_baseline"] is not None, "expected an initial baseline prompt to be learned")
        print("[ok] richer session metadata is present")

        ran = client.request(
            "POST",
            f"/sessions/{session_id}/run",
            {"input": "pwd\necho hi\n", "timeout": 5, "quiesce_ms": 300},
        )
        _assert(ran["status"] == 200, "run did not return 200")
        run_body = ran["body"]
        _assert(run_body["reason"] == "marker", f"expected marker completion, got {run_body['reason']!r}")
        _assert(run_body["exit_code"] == 0, f"expected rc=0, got {run_body['exit_code']!r}")
        output = run_body["output"]
        cursor = run_body["cursor"]
        _assert(args.cwd in output, f"expected cwd {args.cwd!r} in read output")
        _assert("hi" in output, "expected echoed command output from run helper")
        print("[ok] run helper returned expected marker-bounded terminal output")

        resized = client.request(
            "POST",
            f"/sessions/{session_id}/resize",
            {"rows": 40, "cols": 120},
        )
        _assert(resized["status"] == 200, "resize did not return 200")

        info = client.request("GET", f"/sessions/{session_id}")
        body = info["body"]["session"]
        _assert(body["rows"] == 40 and body["cols"] == 120, "session dimensions did not update")
        print("[ok] resize is reflected in session info")

        ws_client.connect(f"/sessions/{session_id}/attach?cursor={cursor}")
        session_msg = ws_client.recv_json()
        _assert(session_msg["type"] == "session", "websocket attach did not send session message")
        ws_client.send_json({"type": "input", "input": "echo stream\n"})
        seen_output = False
        seen_prompt = False
        deadline = time.time() + 5
        while time.time() < deadline and not seen_prompt:
            message = ws_client.recv_json(timeout=1)
            if message["type"] == "output" and "stream" in message["output"]:
                seen_output = True
                cursor = message["cursor"]
            if message["type"] == "state" and message.get("reason") == "prompt":
                seen_prompt = True
        _assert(seen_output, "websocket attach did not emit command output")
        _assert(seen_prompt, "websocket attach did not report prompt state")
        print("[ok] websocket attach returned output and prompt state")

        timed_out = client.request(
            "POST",
            f"/sessions/{session_id}/run",
            {"input": "sleep 5\n", "timeout": 0.2, "on_timeout": "interrupt"},
        )
        _assert(timed_out["status"] == 408, "timed-out run did not return 408")
        timeout_body = timed_out["body"]
        _assert(timeout_body["code"] == "RUN_TIMEOUT", "timed-out run missing RUN_TIMEOUT code")
        _assert(timeout_body["on_timeout"] == "interrupt", "timed-out run did not echo timeout policy")
        _assert(timeout_body["timeout_action"] == "interrupted", "timed-out run did not interrupt session")
        _assert(timeout_body["session"]["session_id"] == session_id, "timed-out run missing session state")
        _assert("cursor" in timeout_body["session"], "timed-out run missing current cursor")
        _assert("session_busy" in timeout_body["session"], "timed-out run missing busy state")
        print("[ok] timed-out run returns structured timeout state")

        recovered = client.request(
            "POST",
            f"/sessions/{session_id}/run",
            {"input": "echo recovered\n", "timeout": 5},
        )
        _assert(recovered["status"] == 200, "session did not recover after interrupted timeout")
        _assert("recovered" in recovered["body"]["output"], "recovery run missing expected output")
        print("[ok] interrupted timeout leaves session usable")

        invalid_signal = client.request("POST", f"/sessions/{session_id}/signal", {"signal": "NOPE"})
        _assert(invalid_signal["status"] == 400, "invalid signal did not return 400")
        _assert(invalid_signal["body"]["code"] == "INVALID_SIGNAL", "invalid signal missing INVALID_SIGNAL code")
        _assert(invalid_signal["body"]["session"]["session_id"] == session_id, "invalid signal missing session state")
        print("[ok] invalid signal returns machine-readable error")

        client.request("POST", f"/sessions/{session_id}/write", {"input": "sleep 5\necho after\n"})
        time.sleep(0.3)
        signaled = client.request("POST", f"/sessions/{session_id}/signal", {"signal": "INT"})
        _assert(signaled["status"] == 200, "signal did not return 200")

        output, cursor = _read_until(client, session_id, cursor, "after", timeout=8)
        _assert("sleep 5" in output, "expected foreground sleep command in terminal output")
        print("[ok] SIGINT returned control to the shell")

        deleted = client.request("DELETE", f"/sessions/{session_id}")
        _assert(deleted["status"] == 200, "delete did not return 200")
        session_id = None
        print("[ok] session deleted")

        listed = client.request("GET", "/sessions")
        _assert(
            not any(item["session_id"] == session["session_id"] for item in listed["body"]["sessions"]),
            "deleted session still appears in session list",
        )
        print("[ok] deleted session no longer appears in GET /sessions")

        missing = client.request("GET", f"/sessions/{session['session_id']}")
        _assert(missing["status"] == 404, "missing session lookup did not return 404")
        _assert(missing["body"]["code"] == "SESSION_NOT_FOUND", "missing session lookup missing SESSION_NOT_FOUND code")
        print("[ok] missing sessions return machine-readable not-found errors")
        print("smoke test passed")
        return 0
    except FileNotFoundError as exc:
        print(f"smoke test failed: {exc}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"smoke test failed: {exc}", file=sys.stderr)
        return 1
    except (AssertionError, KeyError, TypeError, ValueError) as exc:
        print(f"smoke test failed: {exc}", file=sys.stderr)
        return 1
    finally:
        ws_client.close()
        if session_id is not None:
            try:
                client.request("DELETE", f"/sessions/{session_id}")
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
