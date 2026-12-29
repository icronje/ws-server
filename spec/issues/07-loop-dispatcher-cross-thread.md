# 07: LoopDispatcher - Cross-Thread uWS::Loop::defer()

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement thread-safe cross-thread messaging for uWS workers:
- `LoopDispatcher::register_loop(Loop*)` / `unregister_loop(Loop*)` called from worker threads
- `defer_to_loop(index, Task&&)` → posts lambda to specific worker's loop
- `broadcast(Task&&)` → posts copy of lambda to ALL registered loops
- `loop_count()` → number of active workers
- Thread-safe via mutex protecting `vector<Loop*>`
- Used by ChannelRegistry for pub/sub broadcast across workers

**Blocked by:** 01: Project Structure & Build System

**Status:** ready-for-agent

- [ ] Worker registers loop on startup, unregisters on shutdown
- [ ] defer_to_loop(0, task) executes task on worker 0's loop
- [ ] broadcast(task) executes task on all workers' loops
- [ ] Thread-safe: concurrent register/unregister/defer from multiple threads
- [ ] No crashes or data races under stress
