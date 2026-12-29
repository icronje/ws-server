# 11: Graceful Shutdown - SIGINT/SIGTERM Handling

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement signal handling and clean shutdown sequence:
- Main thread traps `SIGINT` (Ctrl+C) and `SIGTERM` (systemd/Docker)
- `shutdown()`: set atomic `shutdown_requested=true`, close all listening sockets via `us_listen_socket_close()`
- Worker loops: stop accepting new connections, existing connections continue
- Send WebSocket close frame (code 1001 "going away") to each connected client
- Main thread joins all worker threads with timeout (configurable, default 30s)
- Force exit (exit code 1) if threads don't join within timeout
- Clean up: SSL_CTX free, Loop destruction, App destruction

**Blocked by:** 08: WsServer Core

**Status:** ready-for-agent

- [ ] SIGINT → shutdown initiated, listeners closed
- [ ] SIGTERM → same behavior
- [ ] No new connections accepted after shutdown starts
- [ ] Existing connections receive close frame (1001)
- [ ] All worker threads join within timeout
- [ ] Force exit if timeout exceeded
- [ ] No resource leaks (SSL_CTX, Loops, threads)
- [ ] Integration test: start server, send SIGTERM, verify clean exit
