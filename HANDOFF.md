# vpsexec handoff

Current repo state:
- Git repo initialized in `/workspace/vpsexec`.
- Baseline commit exists: `ccbfe7a` (`Initial single-shell HTTP exec service`).
- Working tree has uncommitted changes:
  - `server.py` rewritten from single shared bash RPC to per-session PTY design.
  - `.gitignore` added for `__pycache__/`.

What changed:
- Replaced the old global `/exec` + `/reset` model with isolated PTY sessions.
- New API shape in `server.py`:
  - `POST /sessions`
  - `GET /sessions`
  - `GET /sessions/{id}`
  - `POST /sessions/{id}/write`
  - `POST /sessions/{id}/read`
  - `POST /sessions/{id}/run`
  - `POST /sessions/{id}/signal`
  - `POST /sessions/{id}/resize`
  - `GET /sessions/{id}/attach`
  - `GET /sessions/{id}/stream`
  - `DELETE /sessions/{id}`
- Sessions now have:
  - isolated shell process groups
  - PTY-backed interactive semantics
  - cursor-based buffered reads
  - explicit marker-based `run` helper for shell commands
  - bidirectional WebSocket attach from a cursor
  - SSE attach streaming from a cursor
  - richer runtime metadata for agent clients
  - idle cleanup via janitor thread
  - per-session resize and signal support

What was verified:
- `python3 -m py_compile server.py` succeeded.
- In-process smoke test succeeded:
  - created `SessionManager`
  - created a PTY session
  - wrote a command
  - read expected output
  - sent `SIGINT`
  - shut session down cleanly
- HTTP listener startup on `127.0.0.1` succeeded in this environment.
- HTTPS API reachability was verified against the running server.
- `POST /sessions` now returns a structured `503` JSON error when PTY allocation fails, instead of dropping the connection.
- PTY allocation now works in this container:
  - `pty.openpty()` succeeds
  - `devpts` is mounted with `ptmxmode=666`
- End-to-end HTTPS session lifecycle now works against the running server on `127.0.0.1:18022`:
  - create session
  - list sessions
  - inspect richer session metadata
  - use marker-based `run` for `pwd` / `echo hi`
  - resize session and confirm updated dimensions via `GET /sessions/{id}`
  - use `attach` for bidirectional WebSocket input/output from a cursor
  - use `stream` to attach from a cursor and receive output/state SSE events
  - send `SIGINT` to interrupt a foreground `sleep`
  - delete session
  - confirm the session is removed from `GET /sessions`
- `README.md` now documents:
  - local startup
  - token handling
  - `curl -k` examples for `read`, marker-based `run`, and `stream`
  - the WebSocket attach message model
- `smoke_test.py` now verifies:
  - metadata fields
  - marker-based `run`
  - bidirectional WebSocket attach behavior
  - signal/delete lifecycle

What is still not verified here:
- No broader automated test suite or CI coverage exists yet for the HTTP API.
- Validation here is still integration-smoke coverage rather than exhaustive concurrency/regression testing.

Known behavior / design notes:
- PTY sessions will echo typed input; clients should treat `/read` as terminal stream output, not RPC-only command output.
- `run` is now for ordinary shell command execution; REPLs and TUIs should prefer `attach`.
- Default shell argv currently adds `--noprofile --norc` only for `bash`/`sh`.
- `BIND_HOST` can be overridden with `VPS_EXEC_HOST`; otherwise it resolves Tailscale IP.

Recommended next steps when back:
1. Decide whether to commit the PTY rewrite as-is or add docs/helpers first.
2. Decide whether the current prompt/quiescence heuristics are sufficient for the intended agent client, or whether prompt configuration should be mandatory per session.
3. Decide whether the current WebSocket attach shape is enough, or whether it should eventually replace SSE for agent clients entirely.
4. Add broader regression coverage if you want higher confidence around buffer truncation, concurrent sessions, and janitor cleanup.

Likely follow-up improvements:
- Add a `README.md` with example `curl` usage.
- Add a tiny client script or smoke-test script for session lifecycle.
- Consider whether SSE should remain once WebSocket attach is the default interactive path.
