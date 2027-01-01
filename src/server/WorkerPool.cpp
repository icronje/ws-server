// WorkerPool.cpp - Real implementation using uWS + threads

#include "server/WorkerPool.hpp"

#include <uwebsockets/App.h>

#include <spdlog/spdlog.h>

#include <chrono>
#include <cstdint>
#include <mutex>
#include <memory>

namespace ws::server {

// Per-worker state that lives for the duration of the worker thread
struct WorkerState {
    uWS::App app;
    std::size_t slot = 0;
    std::uint32_t worker_index = 0;
};

class RealWorkerPool : public WorkerPool {
public:
    explicit RealWorkerPool(WorkerPoolConfig config) : config_(std::move(config)) {}

    void start(WorkerReadyHook on_worker_ready, ErrorHandler on_error = {}) override {
        if (running_.load(std::memory_order_acquire)) return;

        stopping_.store(false, std::memory_order_release);
        running_.store(true, std::memory_order_release);

        const std::uint32_t workers = worker_count();
        spdlog::info("Starting {} worker(s) on {}:{}", workers, config_.host, config_.port);

        workers_.reserve(workers);
        for (std::uint32_t i = 0; i < workers; ++i) {
            workers_.emplace_back(&RealWorkerPool::worker_main, this, i,
                                  on_worker_ready, on_error);
        }
    }

    void shutdown() override {
        if (!running_.exchange(false, std::memory_order_acq_rel)) return;
        stopping_.store(true, std::memory_order_release);

        spdlog::info("Shutting down worker pool");

        std::vector<std::size_t> slots;
        {
            std::lock_guard<std::mutex> lock(close_hooks_mutex_);
            slots.reserve(worker_slots_.size());
            for (const auto& worker : worker_slots_) {
                slots.push_back(worker.second);
            }
        }

        for (const std::size_t slot : slots) {
            dispatcher_.defer_to_loop(slot, [this, slot]() {
                Task hook;
                {
                    std::lock_guard<std::mutex> lock(close_hooks_mutex_);
                    const auto entry = close_hooks_.find(slot);
                    if (entry != close_hooks_.end()) {
                        hook = entry->second;
                    }
                }
                if (hook) hook();
            });
        }

        for (std::thread& worker : workers_) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        workers_.clear();

        {
            std::lock_guard<std::mutex> lock(close_hooks_mutex_);
            close_hooks_.clear();
        }
    }

    bool running() const noexcept override {
        return running_.load(std::memory_order_acquire);
    }

    std::uint32_t worker_count() const noexcept override {
        if (config_.worker_threads > 0) return config_.worker_threads;
        const unsigned int hardware = std::thread::hardware_concurrency();
        return hardware == 0 ? 1U : hardware;
    }

    LoopDispatcher& dispatcher() noexcept override { return dispatcher_; }

    std::uint64_t next_connection_id() noexcept override {
        return next_connection_id_.fetch_add(1, std::memory_order_relaxed);
    }

private:
    void worker_main(std::uint32_t worker_index,
                     WorkerReadyHook on_worker_ready,
                     ErrorHandler on_error) {
        // WorkerState lives for the entire worker thread lifetime
        WorkerState state;
        state.worker_index = worker_index;

        uWS::Loop* loop = state.app.getLoop();
        state.slot = dispatcher_.register_loop(loop, worker_index);
        {
            std::lock_guard<std::mutex> lock(close_hooks_mutex_);
            worker_slots_[worker_index] = state.slot;
        }

        // Register close hook - captures state by reference (safe because state lives
        // for the entire worker thread lifetime)
        register_close_hook(state.slot, [&state]() { state.app.close(); });

        // Call the hook to let WsServer install all handlers
        on_worker_ready(state.app, loop, worker_index);

        state.app.listen(config_.host, static_cast<int>(config_.port),
                   [this, worker_index, on_error](us_listen_socket_t* listen_socket) {
                       if (!listen_socket) {
                           const std::string error = "Worker " + std::to_string(worker_index) + 
                               " failed to bind " + config_.host + ":" + std::to_string(config_.port);
                           spdlog::error("{}", error);
                           if (on_error) on_error(worker_index, error);
                           stopping_.store(true, std::memory_order_release);
                           return;
                       }
                       spdlog::info("Worker {} listening on {}:{}", worker_index, config_.host, config_.port);
                   });

        // Run the event loop
        state.app.run();

        dispatcher_.unregister_loop(loop);
        unregister_close_hook(state.slot);
        {
            std::lock_guard<std::mutex> lock(close_hooks_mutex_);
            worker_slots_.erase(worker_index);
        }
    }

    void register_close_hook(std::size_t slot, Task close_hook) {
        std::lock_guard<std::mutex> lock(close_hooks_mutex_);
        close_hooks_[slot] = std::move(close_hook);
    }

    void unregister_close_hook(std::size_t slot) {
        std::lock_guard<std::mutex> lock(close_hooks_mutex_);
        close_hooks_.erase(slot);
    }

    WorkerPoolConfig config_;
    LoopDispatcher dispatcher_;

    std::map<std::size_t, Task> close_hooks_;
    mutable std::mutex close_hooks_mutex_;
    std::map<std::uint32_t, std::size_t> worker_slots_;

    std::vector<std::thread> workers_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<std::uint64_t> next_connection_id_{1};
};

// FakeWorkerPool for testing - runs everything synchronously on the calling thread
class FakeWorkerPool : public WorkerPool {
public:
    explicit FakeWorkerPool(WorkerPoolConfig config) : config_(std::move(config)) {}

    void start(WorkerReadyHook /*on_worker_ready*/, ErrorHandler /*on_error*/ = {}) override {
        if (running_) return;
        running_ = true;
        // In fake mode, tests drive handlers directly without uWS
        // The hook is not called; tests construct their own test fixtures
        (void)0; // suppress unused parameter warning
    }

    void shutdown() override {
        if (!running_) return;
        running_ = false;
        dispatcher_.clear();
    }

    bool running() const noexcept override { return running_; }

    std::uint32_t worker_count() const noexcept override { return 1; }

    LoopDispatcher& dispatcher() noexcept override { return dispatcher_; }

    std::uint64_t next_connection_id() noexcept override {
        return next_connection_id_++;
    }

private:
    WorkerPoolConfig config_;
    LoopDispatcher dispatcher_;
    bool running_ = false;
    std::uint64_t next_connection_id_ = 1;
};

std::unique_ptr<WorkerPool> make_worker_pool(const WorkerPoolConfig& config) {
    return std::make_unique<RealWorkerPool>(config);
}

std::unique_ptr<WorkerPool> make_fake_worker_pool(const WorkerPoolConfig& config) {
    return std::make_unique<FakeWorkerPool>(config);
}

} // namespace ws::server
