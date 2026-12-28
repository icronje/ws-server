// LoopDispatcher - Cross-Thread uWS::Loop::defer()
//
// Thread-safe registry of uWS worker event loops. Enables one worker thread to
// post a task onto another worker's event loop via uWS::Loop::defer(), and to
// broadcast a task to every registered worker loop.
//
// The dispatcher is the cross-thread backbone used by ChannelRegistry for
// pub/sub fan-out across workers.

#ifndef WS_SERVER_LOOP_DISPATCHER_HPP
#define WS_SERVER_LOOP_DISPATCHER_HPP

#include <cstddef>
#include <functional>
#include <mutex>
#include <utility>
#include <vector>

namespace uWS {
class Loop;
} // namespace uWS

namespace ws::server {

/// A unit of work that can be copied and posted to one or many event loops.
/// std::function (not uWS::MoveOnlyFunction) because broadcast() must post a
/// *copy* of the same task to every registered loop.
using Task = std::function<void()>;

/// Thread-safe registry mapping worker index -> uWS event loop.
///
/// Workers call register_loop() on startup and unregister_loop() on shutdown.
/// Any thread may then use defer_to_loop() to post work onto a specific
/// worker's loop, or broadcast() to post work onto every registered loop.
///
/// Thread-safety: all public members are safe to call concurrently from any
/// number of threads. The mutex protects the vector of registered loops.
class LoopDispatcher {
public:
    LoopDispatcher() = default;

    /// Non-copyable and non-movable: the mutex must not be duplicated.
    LoopDispatcher(const LoopDispatcher &) = delete;
    LoopDispatcher &operator=(const LoopDispatcher &) = delete;
    LoopDispatcher(LoopDispatcher &&) = delete;
    LoopDispatcher &operator=(LoopDispatcher &&) = delete;

    /// Register a worker event loop. Returns the worker index assigned to it.
    ///
    /// Safe to call from the worker thread itself during startup. Registering
    /// the same loop twice is a no-op and returns the existing index.
    std::size_t register_loop(uWS::Loop *loop);

    /// Remove a previously registered worker event loop.
    ///
    /// Safe to call from the worker thread itself during shutdown. Unregistering
    /// a loop that is not registered is a no-op.
    void unregister_loop(uWS::Loop *loop);

    /// Post a task to the event loop of the worker at `index`.
    ///
    /// Returns false if no worker is registered at that index (task dropped).
    /// The task is executed on the target worker's thread, never the caller's.
    bool defer_to_loop(std::size_t index, Task &&task);

    /// Post a copy of the task to EVERY registered worker loop.
    ///
    /// Returns the number of loops the task was posted to. Loops that are
    /// unregistered concurrently are skipped safely.
    std::size_t broadcast(Task &&task);

    /// Number of currently active (registered) workers.
    std::size_t loop_count() const;

    /// Look up the loop registered at `index`, or nullptr if none.
    uWS::Loop *loop_at(std::size_t index) const;

    /// Remove every registered loop. Used during shutdown/teardown.
    void clear();

private:
    /// Guards `loops_`. Must be held only for the duration of the vector
    /// operation; never held while posting a task to a loop, to avoid
    /// deadlocking against a worker that is itself registering/unregistering.
    mutable std::mutex mutex_;

    /// Registered worker loops, indexed by worker index.
    std::vector<uWS::Loop *> loops_;
};

} // namespace ws::server

#endif // WS_SERVER_LOOP_DISPATCHER_HPP
