# 08: WsServer Core - Worker Lifecycle, Routing, TLS

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement the main server class orchestrating workers:
- `WsServer(config)` constructor: parses config, creates AuthVerifier, RateLimiter, MessageRouter per worker
- `start()` → spawns N worker threads (N = hardware_concurrency or config)
- Worker thread: creates Loop, registers with LoopDispatcher, creates App, sets up routes, binds with SO_REUSEPORT
- `setup_routes()`: WS endpoint with `.upgrade`, `.open`, `.message`, `.drain`, `.close` callbacks
- `.upgrade`: extract auth headers/query → AuthVerifier.verify_upgrade() → res->upgrade<SessionData>() or 401
- `.message`: rate limit check → FrameCodec.parse_frame() → MessageRouter.route() → handler
- `.drain`: clear backpressure_active flag
- `.close`: unsubscribe from channels, log disconnect
- TLS: SSL_CTX creation, cert/key load, cipher suites, min TLS 1.2
- `shutdown()`: close listen sockets, send close frames (1001), join workers with timeout
- Signal handlers (SIGINT/SIGTERM) on main thread

**Blocked by:** 01, 02, 03, 04, 05, 06, 07

**Status:** ready-for-agent

- [ ] Server starts N workers, each binds to same port (SO_REUSEPORT)
- [ ] Valid JWT → handshake 101, connection established
- [ ] Invalid/no token → 401, connection rejected
- [ ] Message flow: rate limit → frame parse → router → handler → response
- [ ] Rate limit exceeded → error frame + close 4008
- [ ] Backpressure: buffered > 1MiB → flag set, drain clears it
- [ ] TLS enabled → HTTPS/WSS works with modern ciphers
- [ ] SIGINT → graceful shutdown, all threads join within timeout
- [ ] Integration test: full handshake + message exchange
