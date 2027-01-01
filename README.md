# ws-server

A C++20 WebSocket server built on [uWebSockets](https://github.com/uNetworking/uWebSockets)
and [uSockets](https://github.com/uNetworking/uSockets).

The server is multi-threaded: each worker runs its own event loop and binds the
same port with SO_REUSEPORT, so the kernel load-balances connections across
the workers. No locking is needed on the message hot path.

## Features

- **Multi-threaded** - Multiple workers with SO_REUSEPORT load balancing
- **WebSocket protocol** - RFC 6455 compliant frame codec
- **JSON envelopes** - Structured message routing with opcodes
- **Authentication** - JWT (HS256/RS256 via JWKS) + rate limiting
- **Pub/Sub** - Channel-based message delivery with acknowledgments
- **Configuration** - JSON config with CLI override support
- **Observability** - Structured logging, health endpoints
- **Testable Architecture** - WorkerPool abstraction enables fast, deterministic tests

## Quick Start

### Build
```bash
./scripts/bootstrap.sh    # Install dependencies (vcpkg + uWebSockets)
./scripts/build.sh        # Build with CMake (Release)
```

### Run
```bash
# With default config (config/server.json)
./build/ws-server

# Override port via CLI
./build/ws-server --port 8080

# Custom config path
./build/ws-server --config /path/to/server.json
```

### Configuration
Default config at config/server.json:
```json
{
  "server": {"host": "0.0.0.0", "port": 18099, "worker_threads": 0},
  "tls": {"enabled": false},
  "auth": {"enabled": true, "mode": "hs256", "jwt_secret": "..."},
  "rate_limit": {"enabled": true, "tokens_per_second": 100.0},
  "logging": {"level": "info"},
  "channels": {"max_subscriptions_per_session": 32, "namespace": "org"}
}
```

CLI overrides: --port overrides server.port in config.

## Production Deployment

### Systemd Service (Recommended)
```bash
# As root
useradd -r -s /usr/sbin/nologin -d /opt/ws-server orgxpert
mkdir -p /opt/ws-server/{bin,config}
cp build/ws-server /opt/ws-server/bin/
chown -R orgxpert:orgxpert /opt/ws-server

# Create config with your JWT secret
cat > /opt/ws-server/config/server.json << EOF
{
  "server": {"host": "0.0.0.0", "port": 8080, "worker_threads": 0},
  "auth": {"enabled": true, "mode": "hs256", "jwt_secret": "YOUR_JWT_SECRET"}
}
EOF

# Install systemd unit
cat > /etc/systemd/system/ws-server.service << EOF
[Unit]
Description=ws-server WebSocket Server
After=network.target

[Service]
Type=simple
User=orgxpert
WorkingDirectory=/opt/ws-server
ExecStart=/opt/ws-server/bin/ws-server --port 8080
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ws-server
```

### Zero-Downtime Updates
```bash
# Config changes only
sudo systemctl restart ws-server

# Binary updates (requires brief stop)
sudo systemctl stop ws-server
cp new-ws-server /opt/ws-server/bin/ws-server
sudo systemctl start ws-server
```

### TLS Termination
Run ws-server WITHOUT TLS (tls.enabled: false). Terminate TLS at reverse proxy (nginx, Caddy, Traefik).

## API Reference

### WebSocket Protocol
Connect: ws://host:port/

Envelope format:
{
  "op": "subscribe|unsubscribe|publish|echo",
  "id": "request-id",
  "channel": "channel-name",
  "payload": {}
}

### Opcodes
| Opcode | Description |
|--------|-------------|
| 1 (echo) | Echo request/response |
| 2 (echo_binary) | Binary echo |
| 10 (subscribe) | Subscribe to channel |
| 11 (unsubscribe) | Unsubscribe |
| 20 (publish) | Publish to channel |
| 21 (publish_ack) | Publish acknowledgment |

### Authentication
Include JWT in connection:
ws://host:port/?token=eyJhbGciOiJIUzI1NiIs...

Or via Authorization: Bearer <token> header.

### Rate Limiting
Default: 100 tokens/sec, burst 200. Configured in rate_limit.

## Testing

### Unit Tests (Catch2)
```bash
cd build && ctest --output-on-failure
```

### Integration Tests (Python)
```bash
python3 tests/test_client.py --url ws://localhost:8080/ --token <JWT>
```

## Architecture

The codebase follows **deep module** principles: small interfaces hiding substantial implementation.

```
src/
├── main.cpp                      # Entry point, CLI parsing, config loading
├── config/ConfigLoader           # JSON configuration → ServerConfig
├── protocol/
│   ├── FrameCodec                # Zero-copy binary frame encoding/decoding
│   ├── JsonEnvelope              # JSON envelope helpers (pub/sub payloads)
│   └── MessageRouter             # Opcode → handler dispatch table (256 slots)
├── handlers/
│   ├── EchoAndPubSub             # Echo, subscribe, unsubscribe, publish handlers
│   ├── ChannelRegistry           # Channel → ConnectionKey[] (thread-safe)
│   ├── DeliveryRegistry          # Worker index → DeliveryHook (thread-safe)
│   └── DeliveryHook              # Cross-worker frame delivery callback
├── security/
│   ├── AuthVerifier              # JWT (HS256/RS256/HMAC) verification
│   ├── RateLimiter               # Token-bucket rate limiting
│   └── JwksClient                # JWKS fetching + caching for RS256
├── server/
│   ├── WsServer                  # **Orchestrator**: config, registries, WorkerPool
│   ├── WorkerPool                # **Seam**: worker lifecycle abstraction
│   │   ├── RealWorkerPool        # uWS + threads (production)
│   │   └── FakeWorkerPool        # Synchronous, no uWS (tests)
│   ├── LoopDispatcher            # Cross-thread uWS::Loop::defer() registry
│   ├── SessionData               # Per-connection state (trivially copyable, ≤256B)
│   └── Socket                    # uWS::WebSocket<SessionData> type alias
└── utils/                        # Logging, FNV-1a64 hash
```

### Key Architectural Decisions

#### WorkerPool Seam (`src/server/WorkerPool.hpp`)
The `WorkerPool` interface separates **what workers do** (routing, auth, pub/sub) from **how they're wired to uWS** (thread spawning, loop registration, close hooks).

```cpp
class WorkerPool {
public:
    using WorkerReadyHook = std::function<void(uWS::App&, uWS::Loop*, std::uint32_t)>;
    virtual void start(WorkerReadyHook, ErrorHandler) = 0;
    virtual void shutdown() = 0;
    virtual bool running() const = 0;
    virtual std::uint32_t worker_count() const = 0;
    virtual LoopDispatcher& dispatcher() = 0;
    virtual std::uint64_t next_connection_id() = 0;
};
```

**Two adapters prove the seam is real:**
- `RealWorkerPool` — Production: spawns threads, runs uWS event loops
- `FakeWorkerPool` — Tests: runs synchronously, no uWS, no threads

`WsServer` depends only on the `WorkerPool` interface. In production it gets a `RealWorkerPool`; in tests it gets a `FakeWorkerPool`. This makes `WsServer` tests fast, deterministic, and isolated from uWS quirks.

#### Depth via Hidden Complexity
| Module | Interface Size | Hidden Complexity |
|--------|----------------|-------------------|
| `AuthVerifier` | 5 methods | JWT parsing, JWKS fetching, RS256/HS256/HMAC |
| `WorkerPool` | 7 methods | Thread lifecycle, uWS App, slot mapping, close hooks |
| `MessageRouter` | 4 methods | 256-slot opcode dispatch |
| `FrameCodec` | 3 methods | Zero-copy binary framing |
| `LoopDispatcher` | 8 methods | Cross-thread defer/broadcast, worker↔slot mapping |

Each module's interface is **much smaller** than its implementation — the hallmark of depth.

#### Deletion Test
- Delete `WorkerPool` → All uWS threading complexity vanishes from `WsServer`
- Delete `AuthVerifier` → All JWT/JWKS/crypto complexity vanishes
- Delete `ChannelRegistry` + `DeliveryRegistry` → All pub/sub fan-out complexity vanishes

These modules earn their keep.

## License
MIT
