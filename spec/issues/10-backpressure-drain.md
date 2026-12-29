# 10: Backpressure & Drain Handling

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement backpressure detection and telemetry frame dropping:
- Config: `backpressure_threshold_bytes` (default 1,048,576 = 1 MiB), `max_backpressure_duration_ms` (default 5000), `drop_telemetry_on_backpressure` (default true)
- In `.message` callback: check `ws->getBufferedAmount() > threshold` → set `session.backpressure_active = true`
- In `.drain` callback: if `backpressure_active` and buffered < threshold → clear flag
- Frame priority: Critical (Ack, Error, Close) always sent; Telemetry (metrics, presence) dropped when backpressure_active
- Integration: MessageRouter handlers check `session.backpressure_active` before sending non-critical frames
- Optional: Close connection if backpressure sustained > max_duration (configurable)

**Blocked by:** 08: WsServer Core

**Status:** ready-for-agent

- [ ] Slow client (not reading) → buffered amount exceeds threshold → backpressure_active = true
- [ ] Critical frames (Ack, Error) still sent during backpressure
- [ ] Telemetry frames dropped when backpressure_active
- [ ] Client catches up → drain fires → backpressure_active = false
- [ ] Sustained backpressure > max_duration → connection closed (if enabled)
- [ ] Integration test: simulate slow client, verify drop/keep behavior
