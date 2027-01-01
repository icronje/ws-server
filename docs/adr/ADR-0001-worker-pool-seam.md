# ADR-0001: Extract WorkerPool Seam for Testability and Concurrency Isolation

**Date**: 2027-01-01
**Status**: Accepted

## Context

The `WsServer` class was a **shallow orchestrator** masquerading as a deep module. Its interface (constructor + 6 public methods) leaked implementation concerns:
- Worker thread spawning/joining
- uWS `App` creation and `app.run()` event loop
- `LoopDispatcher` slot registration with race-condition handling
- Close-hook wiring for graceful shutdown
- Connection ID generation (`next_connection_id_`)

The `worker_main` method (200+ lines) mixed **what a worker does** (routing, auth, rate-limiting, pub/sub) with **how it's wired to uWS** (App creation, loop registration, hook registration).

This made `WsServer` hard to test: any test required spinning up real uWS event loops and threads. No fast, deterministic unit tests were possible.

## Decision

Extract a `WorkerPool` interface (`src/server/WorkerPool.hpp`) that encapsulates **all uWS threading concerns**:

```cpp
class WorkerPool {
public:
    using WorkerReadyHook = std::function<void(uWS::App&, uWS::Loop*, std::uint32_t)>;
    using ErrorHandler = std::function<void(std::uint32_t, std::string_view)>;

    virtual ~WorkerPool() = default;
    virtual void start(WorkerReadyHook, ErrorHandler) = 0;
    virtual void shutdown() = 0;
    virtual bool running() const = 0;
    virtual std::uint32_t worker_count() const = 0;
    virtual LoopDispatcher& dispatcher() = 0;
    virtual std::uint64_t next_connection_id() = 0;
};
```

Provide two adapters:
1. **`RealWorkerPool`** — Production: spawns threads, runs uWS event loops, handles slot mapping, close hooks, connection IDs
2. **`FakeWorkerPool`** — Tests: runs synchronously, no uWS, no threads

`WsServer` now:
- Owns `std::unique_ptr<WorkerPool> worker_pool_`
- Constructs `WorkerPoolConfig` from `ServerConfig` (subset of fields)
- Defines a `WorkerReadyHook` lambda that installs per-worker handlers (router, limiter, auth, connection table, delivery hook)
- Delegates `start()`, `shutdown()`, `worker_count()`, `dispatcher()`, `next_connection_id()` to the pool

## Consequences

### Positive
- **Depth achieved**: `WsServer` interface shrinks; uWS threading complexity hidden behind `WorkerPool`
- **Testability**: `FakeWorkerPool` enables fast, deterministic `WsServer` tests without uWS/threads
- **Real seam**: Two adapters (`RealWorkerPool`, `FakeWorkerPool`) prove the seam is real
- **Concurrency isolation**: `WorkerPool` can be swapped for different models (e.g., single-threaded dev, thread-per-core prod)
- **Locality**: All uWS threading quirks concentrated in `RealWorkerPool`

### Negative
- **Indirection**: `WsServer` now accesses `LoopDispatcher` and connection IDs via `WorkerPool` (one extra call)
- **Config splitting**: `ServerConfig` → `WorkerPoolConfig` mapping required (boilerplate)
- **Hook complexity**: `WorkerReadyHook` lambda in `WsServer::start()` is large (but this is the *point* — it's the per-worker setup that *should* be in WsServer)

### Neutral
- `WorkerPoolConfig` is a subset of `ServerConfig` — some fields duplicated (acceptable for clear ownership)
- `FakeWorkerPool` doesn't call the hook (tests use different fixtures) — documented

## Alternatives Considered

1. **Keep as-is** — Rejected: `WsServer` demonstrably shallow (interface ≈ implementation); no testability
2. **Extract only thread management** — Rejected: Doesn't solve uWS App lifecycle, slot mapping, close hooks
3. **Make WsServer a template on WorkerPool** — Rejected: Over-engineered; virtual interface is sufficient and clearer

## Verification

- All 58 existing tests pass
- `WsServer` compiles with both `RealWorkerPool` (production) and `FakeWorkerPool` (test builds)
- Build time unchanged; binary size unchanged

## Related

- Deep module principles from `codebase-design` skill
- "One adapter = hypothetical seam, two = real" — this ADR establishes a real seam
