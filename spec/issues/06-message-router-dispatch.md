# 06: MessageRouter - Opcode Dispatch Table

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement opcode → handler dispatch table:
- `MessageRouter` class with fixed array[256] of `function<bool(SessionData&, string_view, WebSocket*)>`
- `register_handler(opcode, handler)` → stores in array
- `route(opcode, session, payload, ws)` → bool (true = handled, false = unknown)
- `has_handler(opcode)` → bool
- Handlers return bool: true = handled, false = unknown opcode
- Unknown opcode → caller sends Error frame (opcode 7) and closes

**Blocked by:** 02: SessionData & Core Types, 03: FrameCodec

**Status:** ready-for-agent

- [ ] Register handler for opcode 42 → route(42) calls it
- [ ] Route unknown opcode (e.g., 99) → returns false
- [ ] Handler receives SessionData&, string_view payload, WebSocket*
- [ ] Handler can send frames via ws->send()
- [ ] Unit test: register + route + unknown opcode
