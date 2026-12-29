# C++20 WebSocket Server - Ticket Breakdown

## Dependency Graph

```
01: Project Structure & Build System (CMake + vcpkg)
    │
    ├── 02: SessionData & Core Types
    │       │
    │       ├── 03: FrameCodec - Zero-Copy Binary Frame Parsing
    │       │
    │       ├── 04: Rate Limiter - Token Bucket Per Connection
    │       │
    │       ├── 05: AuthVerifier - JWT/HMAC on Upgrade
    │       │
    │       └── 06: MessageRouter - Opcode Dispatch Table
    │
    ├── 07: LoopDispatcher - Cross-Thread uWS::Loop::defer()
    │
    └── 08: WsServer Core - Worker Lifecycle, Routing, TLS
            │
            ├── 09: Pub/Sub Handlers - Echo, Subscribe, Publish
            │
            ├── 10: Backpressure & Drain Handling
            │
            ├── 11: Graceful Shutdown - SIGINT/SIGTERM Handling
            │
            └── 12: TLS Configuration - Certificates, Ciphers, SNI
                    │
                    └── 13: Unit Tests - Catch2 Test Suite
                    │
                    └── 14: Integration Tests - Python Test Client
                    │
                    └── 15: README & Documentation
```

## Ticket List

| # | Title | Blocked By | Type |
|---|-------|------------|------|
| 01 | Project Structure & Build System (CMake + vcpkg) | None | Foundation |
| 02 | SessionData & Core Types | 01 | Foundation |
| 03 | FrameCodec - Zero-Copy Binary Frame Parsing | 02 | Core |
| 04 | Rate Limiter - Token Bucket Per Connection | 02 | Core |
| 05 | AuthVerifier - JWT/HMAC on Upgrade | 02 | Security |
| 06 | MessageRouter - Opcode Dispatch Table | 02, 03 | Core |
| 07 | LoopDispatcher - Cross-Thread uWS::Loop::defer() | 01 | Concurrency |
| 08 | WsServer Core - Worker Lifecycle, Routing, TLS | 01-07 | Integration |
| 09 | Pub/Sub Handlers - Echo, Subscribe, Publish | 02-04, 06, 07 | Features |
| 10 | Backpressure & Drain Handling | 08 | Reliability |
| 11 | Graceful Shutdown - SIGINT/SIGTERM Handling | 08 | Reliability |
| 12 | TLS Configuration - Certificates, Ciphers, SNI | 08 | Security |
| 13 | Unit Tests - Catch2 Test Suite | 02-06 | Quality |
| 14 | Integration Tests - Python Test Client | 08-11 | Quality |
| 15 | README & Documentation | 01, 13, 14 | Docs |

## Execution Order (Frontier)

**Immediate (no blockers):**
- 01: Project Structure & Build System

**After 01:**
- 02: SessionData & Core Types
- 07: LoopDispatcher

**After 02:**
- 03: FrameCodec
- 04: Rate Limiter
- 05: AuthVerifier
- 06: MessageRouter

**After 01-07 (all core components):**
- 08: WsServer Core (integration)

**After 08:**
- 09: Pub/Sub Handlers
- 10: Backpressure
- 11: Graceful Shutdown
- 12: TLS Config

**After 02-06:**
- 13: Unit Tests

**After 08-11:**
- 14: Integration Tests

**After 01, 13, 14:**
- 15: README & Docs

## Notes

- Tickets 03, 04, 05, 06 can be worked in parallel after 02
- Ticket 07 can be worked in parallel with 02-06 after 01
- Ticket 08 is the major integration point - all core components must be ready
- Tickets 09-12 extend the core server with features
- Tickets 13-15 are quality/docs and can overlap with feature work
