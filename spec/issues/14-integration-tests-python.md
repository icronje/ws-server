# 14: Integration Tests - Python Test Client

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement Python async test script verifying end-to-end behavior:
- `tests/test_client.py` using `websockets` library
- **Handshake with valid JWT**: Connect with `Authorization: Bearer <token>` → 101 Switching Protocols
- **Handshake without auth**: Connect without token → 401 Unauthorized
- **Pub/Sub flow**: Subscribe → Publish → Receive broadcast event
- **Echo**: Send opcode 16 → receive echoed payload
- **Rate limiting**: Send > burst frames rapidly → receive RATE_LIMITED error → disconnect (code 4008)
- **Graceful shutdown**: (optional) Start server subprocess, run tests, send SIGTERM, verify clean exit
- Script exits 0 on all pass, non-zero on any failure
- Documented in README.md with run command

**Blocked by:** 08, 09, 10, 11

**Status:** ready-for-agent

- [ ] `python3 tests/test_client.py` runs all 5 test scenarios
- [ ] Valid auth → 101 + ping/pong works
- [ ] No auth → 401
- [ ] Subscribe → Publish → Event received
- [ ] Echo opcode 16 → echoed payload
- [ ] Rate limit burst → RATE_LIMITED error + disconnect
- [ ] Script exits 0 on success, 1 on failure
- [ ] README documents test run command
