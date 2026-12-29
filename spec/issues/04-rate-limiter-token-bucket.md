# 04: Rate Limiter - Token Bucket Per Connection

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement O(1) token bucket rate limiter stored in SessionData:
- Config: `tokens_per_second` (default 100), `burst_capacity` (default 200), `refill_interval_ms` (default 10)
- State in `SessionData`: `double rate_tokens`, `int64_t rate_last_refill_ns`
- `init(State&)` → fills bucket to burst capacity
- `try_consume(State&)` → bool (true = allowed, false = rate limited); refills based on elapsed time
- Refill only when `elapsed_ns >= refill_interval_ns` (avoids FP overhead on hot path)
- `reset(State&)` → refill to full (e.g., after re-auth)
- Hot path: branch-predicted true for normal traffic

**Blocked by:** 02: SessionData & Core Types

**Status:** ready-for-agent

- [ ] New connection starts with full burst capacity
- [ ] Burst exhaustion: N consumes allowed, N+1 rejected
- [ ] Refill over time: after burst exhausted, wait → tokens return
- [ ] Configurable tokens_per_second, burst_capacity, refill_interval
- [ ] No locks (single-threaded per connection)
- [ ] Unit tests: burst, refill, edge cases pass
