#!/usr/bin/env python3
"""Tiny authed HTTP exec service for VPS debugging.

Transport expectation: Claude reaches this via SafeYolo's mitmproxy
--ignore-hosts passthrough, which CONNECT-tunnels to the VPS's
tailnet IP. Tailscale already encrypts the tunnel; the self-signed
TLS here is just to keep mitmproxy passing through the stream
unmolested (it skips CONNECT to ignore-listed hosts).

Endpoints:
  POST /exec   {"cmd": "...", "timeout": 120}
               -> {"output": "...", "rc": N, "duration_ms": N}
  POST /reset  -> {"ok": true}   (respawn bash if wedged)

Auth: Bearer token in Authorization header.
Token + cert/key live in ~/.vps-exec/ (0600), auto-generated on first run.

Run under tmux:
  tmux new-session -d -s vps-exec 'python3 ~/vps-exec/server.py 2>&1 | tee -a ~/.vps-exec/server.log'
"""
import json
import os
import secrets
import select
import signal
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def _tailscale_ip() -> str:
    """Get the Tailscale IPv4 address (100.x.y.z).

    Tries `tailscale ip -4` first (Linux), falls back to parsing
    ifconfig/ip output for a 100.x.y.z address (macOS, or when the
    CLI isn't available).
    """
    # Fast path: tailscale CLI (works on Linux)
    try:
        result = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True, text=True, timeout=5,
        )
        ip = result.stdout.strip()
        if ip and ip.startswith("100."):
            return ip
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Fallback: parse network interfaces for 100.x.y.z
    import re
    for cmd in [["ifconfig"], ["ip", "-4", "addr"]]:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            for match in re.findall(r"inet\s+(100\.\d+\.\d+\.\d+)", result.stdout):
                return match
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue

    raise RuntimeError("Cannot determine Tailscale IP (no 100.x.y.z found on any interface)")


BIND_HOST = _tailscale_ip()
BIND_PORT = int(os.environ.get("VPS_EXEC_PORT", "18022"))
_SECRETS_DIR = os.path.expanduser("~/.vps-exec")
TOKEN_PATH = os.path.join(_SECRETS_DIR, "token")
CERT_PATH = os.path.join(_SECRETS_DIR, "cert.pem")
KEY_PATH = os.path.join(_SECRETS_DIR, "key.pem")


class BashSession:
    """Long-running bash with sentinel-based command delimiting.

    One bash subprocess lives for the server's lifetime; commands are
    serialised through a lock (so two simultaneous requests can't
    interleave their output or exit codes). State (cwd, env, shell
    functions) persists across calls, which is the whole point of not
    doing subprocess-per-request.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._proc = None
        self._respawn()

    def _respawn(self):
        if self._proc and self._proc.poll() is None:
            self._kill_group(self._proc)
        # --norc/--noprofile so shell init doesn't vary with the operator's
        # rc files; TERM=dumb / PS1='' keeps the stream clean of prompt noise.
        # start_new_session so bash + any children it spawns (sleep, etc.)
        # land in their own process group — lets /reset kill the whole tree,
        # otherwise orphaned children keep the stdout pipe open and /exec's
        # read loop can't see EOF.
        self._proc = subprocess.Popen(
            ["/bin/bash", "--norc", "--noprofile"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            text=True,
            env={**os.environ, "PS1": "", "TERM": "dumb"},
            start_new_session=True,
        )

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            # fall back to killing just the head process
            try:
                proc.kill()
            except ProcessLookupError:
                pass

    def exec(self, cmd: str, timeout: float = 120.0) -> dict:
        with self._lock:
            if self._proc.poll() is not None:
                self._respawn()
            sentinel = f"__DONE_{secrets.token_hex(8)}__"
            start = time.time()
            self._proc.stdin.write(f"{cmd}\n")
            self._proc.stdin.write(f"printf '%s%d\\n' '{sentinel}' $?\n")
            self._proc.stdin.flush()
            lines: list[str] = []
            buf = ""
            # Non-blocking read loop. Plain readline() blocks indefinitely
            # when bash has nothing new to say — defeats the timeout and
            # wedges the whole server (because the lock is held here).
            # select() with a remaining-budget poll lets the timeout fire.
            fd = self._proc.stdout.fileno()
            while True:
                remaining = timeout - (time.time() - start)
                if remaining <= 0:
                    self._respawn()
                    return {
                        "output": "".join(lines) + buf,
                        "rc": -1,
                        "duration_ms": int((time.time() - start) * 1000),
                        "error": "timeout",
                    }
                ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
                if not ready:
                    continue
                chunk = os.read(fd, 65536).decode(errors="replace")
                if not chunk:
                    self._respawn()
                    return {
                        "output": "".join(lines) + buf,
                        "rc": -1,
                        "duration_ms": int((time.time() - start) * 1000),
                        "error": "bash exited",
                    }
                buf += chunk
                # Emit complete lines; last partial stays in buf
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    if line.startswith(sentinel):
                        rc = int(line[len(sentinel):].strip())
                        return {
                            "output": "".join(lines),
                            "rc": rc,
                            "duration_ms": int((time.time() - start) * 1000),
                        }
                    lines.append(line + "\n")

    def reset(self):
        # Intentionally does NOT take the lock — if the lock is held by a
        # wedged exec(), a lock-taking reset would deadlock (the very
        # scenario reset exists to fix). Kill the whole process group
        # (bash + any children like sleep that inherited its stdout); the
        # blocked exec() sees os.read return b"" → bash-exited path,
        # releases the lock, /reset then respawns under it.
        if self._proc and self._proc.poll() is None:
            self._kill_group(self._proc)
        with self._lock:
            self._respawn()


def _ensure_secrets() -> str:
    os.makedirs(_SECRETS_DIR, mode=0o700, exist_ok=True)
    if not os.path.exists(TOKEN_PATH):
        with open(TOKEN_PATH, "w") as f:
            f.write(secrets.token_urlsafe(32))
        os.chmod(TOKEN_PATH, 0o600)
    if not (os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH)):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", KEY_PATH, "-out", CERT_PATH,
                "-days", "3650", "-nodes", "-subj", "/CN=vps-exec",
            ],
            check=True, capture_output=True,
        )
        os.chmod(KEY_PATH, 0o600)
    with open(TOKEN_PATH) as f:
        return f.read().strip()


class Handler(BaseHTTPRequestHandler):
    session: BashSession = None
    token: str = None

    def _auth(self) -> bool:
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        return secrets.compare_digest(header[len(prefix):], self.token)

    def _json(self, status: int, obj: dict):
        body = json.dumps(obj).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except BrokenPipeError:
            pass  # client disconnected before response

    def _log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write(f"[{ts}] {msg}\n")
        sys.stderr.flush()

    @staticmethod
    def _indent(text: str, prefix: str = "    ") -> str:
        if not text:
            return f"{prefix}<empty>"
        return "\n".join(prefix + line for line in text.rstrip("\n").split("\n"))

    def do_POST(self):
        client = self.address_string()
        if not self._auth():
            self._log(f"{client} 401 {self.path}")
            self._json(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode() if length else ""
        if self.path == "/exec":
            try:
                data = json.loads(body) if body else {}
            except json.JSONDecodeError:
                self._log(f"{client} 400 /exec invalid-json")
                self._json(400, {"error": "invalid json"})
                return
            cmd = data.get("cmd")
            if not isinstance(cmd, str) or not cmd.strip():
                self._log(f"{client} 400 /exec missing-cmd")
                self._json(400, {"error": "missing or empty cmd"})
                return
            try:
                timeout = float(data.get("timeout", 120))
            except (TypeError, ValueError):
                timeout = 120
            self._log(f"{client} /exec cmd:\n{self._indent(cmd)}")
            result = self.session.exec(cmd, timeout=timeout)
            err = f" error={result['error']!r}" if result.get("error") else ""
            self._log(
                f"{client} /exec rc={result['rc']} "
                f"dur={result['duration_ms']}ms{err} output:\n"
                f"{self._indent(result['output'])}"
            )
            self._json(200, result)
        elif self.path == "/reset":
            self.session.reset()
            self._log(f"{client} /reset")
            self._json(200, {"ok": True})
        else:
            self._log(f"{client} 404 {self.path}")
            self._json(404, {"error": "not found"})

    def log_message(self, format, *args):
        # Quiet the default one-line access log — _log above carries the
        # informative detail (cmd + rc + output) for /exec; other paths
        # are already logged explicitly. Swallow the default noise.
        return


def main():
    token = _ensure_secrets()
    Handler.session = BashSession()
    Handler.token = token
    # ThreadingHTTPServer: each request handled in its own thread, so /reset
    # isn't queued behind a blocked /exec. Kept trivially safe because the
    # BashSession uses its own lock and /reset is intentionally lock-free
    # until after the kill.
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_PATH, KEY_PATH)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"vps-exec listening on https://{BIND_HOST}:{BIND_PORT}")
    print(f"token at {TOKEN_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", file=sys.stderr)


if __name__ == "__main__":
    main()
