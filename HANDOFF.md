# vpsexec handoff

Current repo state:
- Git repo initialized in `/workspace/vpsexec`.
- Baseline commit exists: `ccbfe7a` (`Initial single-shell HTTP exec service`).
- Working tree has uncommitted changes:
  - `server.py` rewritten from single shared bash RPC to per-session tmux-backed sessions.
  - `.gitignore` added for `__pycache__/`.

What changed:
- Replaced the old global `/exec` + `/reset` model with isolated tmux-backed sessions.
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
  - tmux-backed interactive semantics
  - cursor-based buffered reads
  - explicit marker-based `run` helper for shell commands
  - bidirectional WebSocket attach from a cursor
  - SSE attach streaming from a cursor
  - richer runtime metadata for agent clients
  - idle cleanup via janitor thread
  - per-session resize and signal support

What was verified:
- `python3 -m py_compile server.py` succeeded.
- HTTP listener startup on `127.0.0.1` succeeded in this environment.
- HTTPS API reachability was verified against the running server.
- `POST /sessions` now returns a structured `503` JSON error when tmux session setup fails, instead of dropping the connection.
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
- The full smoke test passes against the tmux backend:
  - `python3 smoke_test.py --base-url https://127.0.0.1:18022 --cwd /workspace/vpsexec`
- `README.md` now documents:
  - local startup
  - token handling
  - tmux-backed session model
  - `GET /capabilities` autodiscovery
  - `curl -k` examples for `read`, marker-based `run`, and `stream`
  - the WebSocket attach message model
- `smoke_test.py` now verifies:
  - capabilities endpoint
  - metadata fields
  - marker-based `run`
  - bidirectional WebSocket attach behavior
  - signal/delete lifecycle

What is still not verified here:
- No broader automated test suite or CI coverage exists yet for the HTTP API.
- Validation here is still integration-smoke coverage rather than exhaustive concurrency/regression testing.

Known behavior / design notes:
- tmux-backed sessions will echo typed input; clients should treat `/read` as terminal stream output, not RPC-only command output.
- `run` is now for ordinary shell command execution; REPLs and TUIs should prefer `attach`.
- Each API session maps to one tmux session/pane.
- Input is delivered with tmux buffer paste semantics rather than direct PTY writes.
- Default shell argv currently adds `--noprofile --norc` only for `bash`/`sh`.
- `BIND_HOST` can be overridden with `VPS_EXEC_HOST`; otherwise it resolves Tailscale IP.

Recommended next steps when back:
1. Decide whether to keep the SSE `stream` endpoint now that WebSocket `attach` is the primary interactive path.
2. Decide whether to expose more tmux-native metadata in `/capabilities` or session info.
3. Add broader regression coverage if you want higher confidence around concurrent sessions, janitor cleanup, and tmux failure modes.
4. Review error handling and timeout policy now that the backend substrate changed.

Likely follow-up improvements:
- Add stable machine-readable error codes instead of only free-form `error` strings.
- Add a configurable `run` timeout policy (`leave_running` vs `interrupt`).
- Consider whether SSE should remain once WebSocket attach is the default interactive path.
