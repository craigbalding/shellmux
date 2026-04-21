# vpsexec

`vpsexec` is a small HTTPS service that exposes isolated tmux-backed shell
sessions over an authenticated JSON API.

It is intended for agent/operator use on a trusted network path such as
Tailscale. The server uses a self-signed certificate by default, so examples
below use `curl -k`.

## Run

Start the server locally:

```bash
VPS_EXEC_HOST=127.0.0.1 VPS_EXEC_PORT=18022 python3 server.py
```

The server prints the token location on startup. By default it lives at:

```bash
~/.vps-exec/token
```

Read it with:

```bash
TOKEN=$(cat ~/.vps-exec/token)
```

## API

Endpoints:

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

Sessions are backed by one tmux session and pane each. Reads return terminal
stream output, not RPC-only command output. That means shell prompts, echoed
input, ANSI redraws, and signal effects can all appear in `/read` output.

Session metadata now includes extra runtime state that is useful to agents,
including `pgid`, `tty_name`, `hostname`, `username`, `shell_argv`,
`helper_available`,
`last_read_at`, `last_write_at`, `last_output_at`, `buffer_bytes`,
`prompt_detected`, `quiescent`, and a short `recent_output_preview`.

The server is also self-describing. `GET /` or `GET /capabilities` returns the
auth scheme, preferred interaction modes, feature flags, endpoint map, and the
WebSocket attach message contract so an agent can discover how to talk to the
service without a README.

## Example

Create a session:

```bash
BASE_URL=https://127.0.0.1:18022
TOKEN=$(cat ~/.vps-exec/token)

SESSION_ID=$(
  curl -sk \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"cwd":"/workspace/vpsexec","rows":30,"cols":100}' \
    "$BASE_URL/sessions" | python3 -c 'import json,sys; print(json.load(sys.stdin)["session_id"])'
)
```

Write commands and read output:

```bash
curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input":"pwd\necho hi\n"}' \
  "$BASE_URL/sessions/$SESSION_ID/write"

curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cursor":0,"timeout":2,"max_bytes":65536}' \
  "$BASE_URL/sessions/$SESSION_ID/read"
```

Run a shell command through the built-in marker helper:

```bash
curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input":"pwd\necho hi\n","timeout":5,"on_timeout":"leave_running"}' \
  "$BASE_URL/sessions/$SESSION_ID/run"
```

`run` is now intended for ordinary shell command execution, not generic
interactive programs. It uses an explicit shell helper plus begin/end markers,
so it is much more reliable for shell commands that pause or emit bursty
output. REPLs and TUIs should use `attach`.

`run` also accepts `on_timeout` with one of:

- `leave_running` (default)
- `interrupt`
- `terminate`

Timeout failures now return structured JSON such as:

```json
{
  "error": "timed out waiting for marker completion",
  "code": "RUN_TIMEOUT",
  "on_timeout": "interrupt",
  "timeout_action": "interrupted",
  "session": {
    "session_id": "...",
    "cursor": 1234,
    "alive": true,
    "closed": false,
    "exit_code": null,
    "session_busy": true
  }
}
```

Other machine-readable error codes now include `SESSION_NOT_FOUND`,
`INVALID_SIGNAL`, and `TMUX_UNAVAILABLE`.

Attach a bidirectional WebSocket stream from the current cursor:

```text
GET /sessions/{id}/attach?cursor=123
```

Client-to-server JSON messages:

- `{"type":"input","input":"echo hi\n"}`
- `{"type":"resize","rows":40,"cols":120}`
- `{"type":"signal","signal":"INT"}`
- `{"type":"ping"}`

Server-to-client JSON messages:

- `{"type":"session", ...}`
- `{"type":"ack", ...}`
- `{"type":"output", ...}`
- `{"type":"state", ...}`
- `{"type":"exit", ...}`
- `{"type":"error", ...}`
- `{"type":"pong", ...}`

If you still want a simple read-only stream, `stream` remains available as a
one-shot SSE endpoint. Example:

```bash
CURSOR=$(
  curl -sk \
    -H "Authorization: Bearer $TOKEN" \
    "$BASE_URL/sessions/$SESSION_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["session"]["cursor"])'
)

curl -skN \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: text/event-stream" \
  "$BASE_URL/sessions/$SESSION_ID/stream?cursor=$CURSOR&timeout=30&quiesce_ms=300"
```

Resize, interrupt, and delete:

```bash
curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"rows":40,"cols":120}' \
  "$BASE_URL/sessions/$SESSION_ID/resize"

curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input":"sleep 10\n"}' \
  "$BASE_URL/sessions/$SESSION_ID/write"

curl -sk \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"signal":"INT"}' \
  "$BASE_URL/sessions/$SESSION_ID/signal"

curl -sk \
  -X DELETE \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE_URL/sessions/$SESSION_ID"
```

## Smoke Test

With the server already running, execute:

```bash
python3 smoke_test.py --base-url https://127.0.0.1:18022 --cwd /workspace/vpsexec
```

The script uses the bearer token from `~/.vps-exec/token`, disables TLS
verification by default, and verifies:

- session creation
- session listing
- richer session metadata
- marker-based `run` behavior
- resize
- bidirectional WebSocket attach behavior
- `SIGINT` against a foreground `sleep`
- session deletion
