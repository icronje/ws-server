# 02: SessionData & Core Types

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Define the trivially copyable per-connection state struct and core type definitions:
- `SessionData` struct (≤256 bytes, trivially copyable, standard layout)
- Fields: connection_id, account_id, permissions_bitmask, connected_at_ns, rate limiter state (tokens, last_refill_ns), backpressure_active, fixed-array subscriptions (32 max, FNV1a64 channel hashes), protocol_version, runtime counters
- System opcode enum (Close=0, Ping=1, Pong=2, Auth=3, Subscribe=4, Unsubscribe=5, Ack=6, Error=7)
- APP_OPCODE_BASE = 16 for application opcodes
- Compile-time static_asserts for size and trivial copyability

**Blocked by:** 01: Project Structure & Build System

**Status:** ready-for-agent

- [ ] `SessionData` compiles and passes `static_assert(std::is_trivially_copyable_v<SessionData>)`
- [ ] `sizeof(SessionData) <= 256`
- [ ] `std::is_standard_layout_v<SessionData>` passes
- [ ] System opcode enum defined with correct values
- [ ] FNV1a64 hash function for channel names available
