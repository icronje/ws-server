#include "LoopDispatcher.hpp"

#include <uwebsockets/Loop.h>
#include <uwebsockets/MoveOnlyFunction.h>

#include <algorithm>
#include <cassert>

namespace ws::server {

namespace {

/// Wrap a copyable Task into the move-only callable uWS::Loop::defer expects.
inline uWS::MoveOnlyFunction<void()> to_move_only(Task task) {
    return uWS::MoveOnlyFunction<void()>(std::move(task));
}

} // namespace

std::size_t LoopDispatcher::register_loop(uWS::Loop *loop,
                                          std::size_t worker_index) {
    if (loop == nullptr) {
        return kInvalidSlot;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    std::size_t slot = kInvalidSlot;

    // Reuse an existing slot if this loop is already registered.
    for (std::size_t i = 0; i < loops_.size(); ++i) {
        if (loops_[i] == loop) {
            slot = i;
            break;
        }
    }

    if (slot == kInvalidSlot) {
        // Reclaim a tombstoned slot (unregistered but index preserved) if one
        // exists, so slots stay stable and are not permanently consumed.
        for (std::size_t i = 0; i < loops_.size(); ++i) {
            if (loops_[i] == nullptr) {
                loops_[i] = loop;
                slot = i;
                break;
            }
        }
    }

    if (slot == kInvalidSlot) {
        loops_.push_back(loop);
        slot = loops_.size() - 1;
    }

    // Remember which worker owns this slot so that callers holding a worker
    // index can resolve it to the correct slot later.
    if (worker_index != kUntrackedWorker) {
        worker_slots_[worker_index] = slot;
    }

    return slot;
}

void LoopDispatcher::unregister_loop(uWS::Loop *loop) {
    if (loop == nullptr) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    for (std::size_t i = 0; i < loops_.size(); ++i) {
        if (loops_[i] == loop) {
            // Tombstone rather than erase: slots must remain stable so that
            // in-flight defer_to_loop(slot) calls never target the wrong
            // worker.
            loops_[i] = nullptr;
            for (auto it = worker_slots_.begin(); it != worker_slots_.end(); ++it) {
                if (it->second == i) {
                    worker_slots_.erase(it);
                    break;
                }
            }
            return;
        }
    }
}

bool LoopDispatcher::defer_to_loop(std::size_t index, Task &&task) {
    uWS::Loop *loop = nullptr;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (index >= loops_.size()) {
            return false;
        }
        loop = loops_[index];
    }

    if (loop == nullptr) {
        return false;
    }

    // Post outside the lock: uWS::Loop::defer() takes its own internal mutex
    // and wakes the target loop; holding ours across that call could
    // deadlock against a worker registering/unregistering at the same time.
    loop->defer(to_move_only(std::move(task)));
    return true;
}

std::size_t LoopDispatcher::broadcast(Task &&task) {
    std::vector<uWS::Loop *> targets;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        targets.reserve(loops_.size());
        for (uWS::Loop *loop : loops_) {
            if (loop != nullptr) {
                targets.push_back(loop);
            }
        }
    }

    // Post a *copy* of the task to each loop, outside the lock.
    for (uWS::Loop *loop : targets) {
        loop->defer(to_move_only(task));
    }

    return targets.size();
}

std::size_t LoopDispatcher::loop_count() const {
    std::lock_guard<std::mutex> lock(mutex_);

    std::size_t count = 0;
    for (uWS::Loop *loop : loops_) {
        if (loop != nullptr) {
            ++count;
        }
    }
    return count;
}

uWS::Loop *LoopDispatcher::loop_at(std::size_t index) const {
    std::lock_guard<std::mutex> lock(mutex_);

    if (index >= loops_.size()) {
        return nullptr;
    }
    return loops_[index];
}

std::size_t LoopDispatcher::slot_for_worker(std::size_t worker_index) const {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto it = worker_slots_.find(worker_index);
    if (it == worker_slots_.end()) {
        return kInvalidSlot;
    }
    return it->second;
}

void LoopDispatcher::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    loops_.clear();
    worker_slots_.clear();
}

} // namespace ws::server
