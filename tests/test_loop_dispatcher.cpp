// Catch2 tests for LoopDispatcher - Cross-Thread uWS::Loop::defer()

#include <catch2/catch_test_macros.hpp>

#include "server/LoopDispatcher.hpp"

#include <uwebsockets/Loop.h>
#include <libusockets.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

using ws::server::LoopDispatcher;
using ws::server::Task;

namespace {

/// A worker thread owning a real uWS event loop, like a uWS worker process
/// would. The loop stays alive for as long as the worker exists.
///
/// uWS::Loop::get() is backed by thread-local storage, so every worker thread
/// obtains its own distinct event loop. The loop object itself is destroyed
/// when its owning thread exits, so the loop must never outlive the thread.
///
/// uSockets' us_loop_run() only stays alive while the loop has at least one
/// non-fallthrough poll, and uWS creates its internal timers as fallthrough
/// polls. We therefore keep a dedicated non-fallthrough timer on the loop to
/// hold it open, and close that timer again to let the loop exit cleanly.
class TestWorker {
public:
    TestWorker() {
        thread_ = std::thread([this] {
            loop_ = uWS::Loop::get();
            keepAlive_ = us_create_timer((us_loop_t *) loop_, 0, 0);
            {
                std::lock_guard<std::mutex> lock(ready_mutex_);
                ready_ = true;
            }
            ready_cv_.notify_all();
            loop_->run();
            {
                std::lock_guard<std::mutex> lock(ready_mutex_);
                stopped_ = true;
            }
            ready_cv_.notify_all();
        });

        // Wait until the worker thread has created its loop.
        std::unique_lock<std::mutex> lock(ready_mutex_);
        ready_cv_.wait(lock, [this] { return ready_; });
    }

    ~TestWorker() {
        if (!thread_.joinable()) {
            return;
        }
        // Closing the keep-alive timer lets us_loop_run() return.
        //
        // us_timer_close() must run on the thread that owns the loop: it stops
        // the poll and frees it, and it decrements the loop's poll count that
        // us_loop_run() tests to decide whether to keep running. Doing that
        // from another thread is a data race, and it also leaves the owning
        // thread blocked in epoll_wait() -- the loop is never woken, so it
        // never notices that the last poll is gone.
        //
        // uWS::Loop::defer() runs the callback on the loop's own thread and
        // wakes the loop up, so the close is processed and the loop exits.
        if (keepAlive_) {
            us_timer_t *timer = keepAlive_;
            keepAlive_ = nullptr;
            loop_->defer([timer] { us_timer_close(timer); });
        }
        {
            std::unique_lock<std::mutex> lock(ready_mutex_);
            ready_cv_.wait(lock, [this] { return stopped_; });
        }
        thread_.join();
    }

    uWS::Loop *loop() const { return loop_; }

private:
    std::thread thread_;
    uWS::Loop *loop_ = nullptr;
    us_timer_t *keepAlive_ = nullptr;
    std::mutex ready_mutex_;
    std::condition_variable ready_cv_;
    bool ready_ = false;
    bool stopped_ = false;
};

/// Waits until `pred` is true or the timeout expires. Returns whether it became true.
template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return pred();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

} // namespace

TEST_CASE("LoopDispatcher registers and unregisters worker loops", "[dispatcher]") {
    LoopDispatcher dispatcher;

    SECTION("starts with zero loops") {
        REQUIRE(dispatcher.loop_count() == 0);
    }

    SECTION("registering a loop increases the count") {
        TestWorker worker;

        const std::size_t index = dispatcher.register_loop(worker.loop());
        REQUIRE(index == 0);
        REQUIRE(dispatcher.loop_count() == 1);
        REQUIRE(dispatcher.loop_at(index) == worker.loop());
    }

    SECTION("registering multiple loops assigns distinct indices") {
        TestWorker w0;
        TestWorker w1;

        const std::size_t i0 = dispatcher.register_loop(w0.loop());
        const std::size_t i1 = dispatcher.register_loop(w1.loop());

        REQUIRE(i0 != i1);
        REQUIRE(dispatcher.loop_count() == 2);
    }

    SECTION("unregistering a loop decreases the count") {
        TestWorker worker;

        dispatcher.register_loop(worker.loop());
        REQUIRE(dispatcher.loop_count() == 1);

        dispatcher.unregister_loop(worker.loop());
        REQUIRE(dispatcher.loop_count() == 0);
    }

    SECTION("unregistering an unknown loop is a no-op") {
        TestWorker worker;

        dispatcher.register_loop(worker.loop());
        dispatcher.unregister_loop(nullptr);
        REQUIRE(dispatcher.loop_count() == 1);
    }

    SECTION("registering the same loop twice does not duplicate it") {
        TestWorker worker;

        const std::size_t first = dispatcher.register_loop(worker.loop());
        const std::size_t second = dispatcher.register_loop(worker.loop());

        REQUIRE(first == second);
        REQUIRE(dispatcher.loop_count() == 1);
    }
}

TEST_CASE("LoopDispatcher defers a task to a specific worker loop", "[dispatcher]") {
    LoopDispatcher dispatcher;
    TestWorker worker;

    dispatcher.register_loop(worker.loop());

    std::atomic<bool> ran{false};
    std::thread::id ran_on;

    REQUIRE(dispatcher.defer_to_loop(0, Task([&] {
        ran_on = std::this_thread::get_id();
        ran.store(true);
    })));

    REQUIRE(wait_for([&] { return ran.load(); }));
    REQUIRE(ran_on != std::this_thread::get_id());
}

TEST_CASE("LoopDispatcher defer_to_loop targets the correct worker", "[dispatcher]") {
    LoopDispatcher dispatcher;
    TestWorker w0;
    TestWorker w1;

    dispatcher.register_loop(w0.loop());
    dispatcher.register_loop(w1.loop());

    std::atomic<int> which{-1};
    std::atomic<bool> ran{false};

    REQUIRE(dispatcher.defer_to_loop(1, Task([&] {
        which.store(1);
        ran.store(true);
    })));

    REQUIRE(wait_for([&] { return ran.load(); }));
    REQUIRE(which.load() == 1);
}

TEST_CASE("LoopDispatcher defer_to_loop fails for an unregistered index", "[dispatcher]") {
    LoopDispatcher dispatcher;

    SECTION("no loops registered at all") {
        std::atomic<bool> ran{false};
        REQUIRE_FALSE(dispatcher.defer_to_loop(0, Task([&] { ran.store(true); })));
        REQUIRE_FALSE(ran.load());
    }

    SECTION("index beyond the registered range") {
        TestWorker worker;
        dispatcher.register_loop(worker.loop());

        std::atomic<bool> ran{false};
        REQUIRE_FALSE(dispatcher.defer_to_loop(99, Task([&] { ran.store(true); })));
        REQUIRE_FALSE(ran.load());
    }

    SECTION("index was unregistered") {
        TestWorker worker;
        dispatcher.register_loop(worker.loop());
        dispatcher.unregister_loop(worker.loop());

        std::atomic<bool> ran{false};
        REQUIRE_FALSE(dispatcher.defer_to_loop(0, Task([&] { ran.store(true); })));
        REQUIRE_FALSE(ran.load());
    }
}

TEST_CASE("LoopDispatcher broadcasts a task to all registered loops", "[dispatcher]") {
    LoopDispatcher dispatcher;
    TestWorker w0;
    TestWorker w1;
    TestWorker w2;

    dispatcher.register_loop(w0.loop());
    dispatcher.register_loop(w1.loop());
    dispatcher.register_loop(w2.loop());

    std::atomic<int> count{0};
    std::mutex set_mutex;
    std::set<std::thread::id> ran_on;

    const std::size_t posted = dispatcher.broadcast(Task([&] {
        {
            std::lock_guard<std::mutex> lock(set_mutex);
            ran_on.insert(std::this_thread::get_id());
        }
        count.fetch_add(1);
    }));

    REQUIRE(posted == 3);
    REQUIRE(wait_for([&] { return count.load() == 3; }));
    REQUIRE(ran_on.size() == 3);
}

TEST_CASE("LoopDispatcher broadcast skips unregistered loops", "[dispatcher]") {
    LoopDispatcher dispatcher;
    TestWorker w0;
    TestWorker w1;

    dispatcher.register_loop(w0.loop());
    dispatcher.register_loop(w1.loop());
    dispatcher.unregister_loop(w1.loop());

    std::atomic<int> count{0};

    const std::size_t posted = dispatcher.broadcast(Task([&] { count.fetch_add(1); }));

    REQUIRE(posted == 1);
    REQUIRE(wait_for([&] { return count.load() == 1; }));
    // Ensure the one that did run is stable and no straggler arrives later.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    REQUIRE(count.load() == 1);
}

TEST_CASE("LoopDispatcher broadcast to zero loops is safe", "[dispatcher]") {
    LoopDispatcher dispatcher;

    std::atomic<int> count{0};
    REQUIRE(dispatcher.broadcast(Task([&] { count.fetch_add(1); })) == 0);
    REQUIRE(count.load() == 0);
}

TEST_CASE("LoopDispatcher is thread-safe under concurrent register/unregister/defer", "[dispatcher][stress]") {
    LoopDispatcher dispatcher;

    constexpr int kWorkers = 4;
    constexpr int kRounds = 200;

    std::vector<std::unique_ptr<TestWorker>> workers;
    for (int i = 0; i < kWorkers; ++i) {
        workers.push_back(std::make_unique<TestWorker>());
    }

    std::atomic<int> executed{0};
    std::atomic<bool> stop{false};

    // Background thread performing concurrent register/unregister churn.
    std::thread churn([&] {
        for (int i = 0; i < kWorkers; ++i) {
            dispatcher.register_loop(workers[static_cast<std::size_t>(i)]->loop());
        }
        for (int round = 0; round < kRounds; ++round) {
            const auto *w = workers[static_cast<std::size_t>(round % kWorkers)].get();
            dispatcher.unregister_loop(w->loop());
            dispatcher.register_loop(w->loop());
            if ((round % 16) == 0) {
                std::this_thread::yield();
            }
        }
    });

    // Several threads deferring and broadcasting concurrently.
    std::vector<std::thread> posters;
    for (int t = 0; t < 4; ++t) {
        posters.emplace_back([&, t] {
            for (int round = 0; round < kRounds; ++round) {
                const std::size_t idx = static_cast<std::size_t>((round + t) % kWorkers);
                dispatcher.defer_to_loop(idx, Task([&] { executed.fetch_add(1); }));
                dispatcher.broadcast(Task([&] { executed.fetch_add(1); }));
                dispatcher.loop_count();
                if ((round % 8) == 0) {
                    std::this_thread::yield();
                }
            }
        });
    }

    churn.join();
    for (auto &p : posters) {
        p.join();
    }

    // Every worker is still registered and usable after the stress run.
    for (int i = 0; i < kWorkers; ++i) {
        dispatcher.register_loop(workers[static_cast<std::size_t>(i)]->loop());
    }
    REQUIRE(dispatcher.loop_count() == kWorkers);

    // A final broadcast must reach every worker exactly once.
    std::atomic<int> final_count{0};
    REQUIRE(dispatcher.broadcast(Task([&] { final_count.fetch_add(1); })) == kWorkers);
    REQUIRE(wait_for([&] { return final_count.load() == kWorkers; }));
    REQUIRE(executed.load() > 0);
}

TEST_CASE("LoopDispatcher keeps worker indices stable across unregister", "[dispatcher]") {
    LoopDispatcher dispatcher;
    TestWorker w0;
    TestWorker w1;

    const std::size_t i1 = dispatcher.register_loop(w1.loop());
    dispatcher.register_loop(w0.loop());

    dispatcher.unregister_loop(w0.loop());

    // w1 must still be reachable at its original index.
    std::atomic<bool> ran{false};
    REQUIRE(dispatcher.defer_to_loop(i1, Task([&] { ran.store(true); })));
    REQUIRE(wait_for([&] { return ran.load(); }));

    // And a fresh registration must not steal w1's index.
    TestWorker w2;
    const std::size_t i2 = dispatcher.register_loop(w2.loop());
    REQUIRE(i2 != i1);
    REQUIRE(dispatcher.loop_at(i1) == w1.loop());
}
