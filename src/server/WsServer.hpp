// WsServer - Core server: worker lifecycle, routing and TLS.
//
// The server owns N worker threads. Each worker runs its own uWS event loop
// and its own MessageRouter / RateLimiter / AuthVerifier instances, so no
// shared state needs locking on the message hot path.
//
// Workers bind the same listening port using SO_REUSEPORT, which the
// operating system load-balances incoming connections across them.

#ifndef WS_SERVER_WS_SERVER_HPP
#define WS_SERVER_WS_SERVER_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryRegistry.hpp"
#include "protocol/MessageRouter.hpp"
#include "security/AuthVerifier.hpp"
#include "security/RateLimiter.hpp"
#include "server/LoopDispatcher.hpp"
#include "server/SessionData.hpp"

namespace ws::server {

/// Server configuration, as read from config/server.json.
struct ServerConfig {
    std::string host = "0.0.0.0";
    std::uint16_t port = 8080;

    /// Number of worker threads. 0 means "use hardware concurrency".
    std::uint32_t worker_threads = 0;

    std::size_t max_payload_bytes = 65536;
    std::uint64_t idle_timeout_ms = 300000;
    std::uint64_t handshake_timeout_ms = 10000;
    std::size_t backpressure_high_water_bytes = 1048576;
    std::size_t backpressure_low_water_bytes = 262144;
    std::uint64_t shutdown_timeout_ms = 10000;

    security::AuthConfig auth;
    security::RateLimitConfig rate_limit;

    /// TLS settings.
    bool tls_enabled = false;
    std::string tls_cert_file;
    std::string tls_key_file;
    std::string tls_min_version = "TLSv1.2";
    std::vector<std::string> tls_cipher_suites;
    std::map<std::string, std::pair<std::string, std::string>> tls_sni_map;
    std::vector<std::string> tls_alpn_protocols{"http/1.1"};

    /// Logging level (spdlog level name).
    std::string log_level = "info";
    std::string log_pattern = "[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] [%t] %v";
    std::string log_file;
};

/// The WebSocket server.
class WsServer {
public:
    /// Construct a server from a configuration.
    explicit WsServer(ServerConfig config);

    /// Non-copyable: the server owns threads and an event loop.
    WsServer(const WsServer &) = delete;
    WsServer &operator=(const WsServer &) = delete;

    /// Start the worker threads and begin listening.
    void start();

    /// Stop the server and join the worker threads.
    void shutdown();

    /// True while the server is running.
    bool running() const noexcept { return running_.load(std::memory_order_acquire); }

    /// The configuration in use.
    const ServerConfig &config() const noexcept { return config_; }

    /// Number of workers the server will run.
    std::uint32_t worker_count() const noexcept;

    /// The cross-thread dispatcher shared by the workers.
    LoopDispatcher &dispatcher() noexcept { return dispatcher_; }

private:
    /// Body of a worker thread: owns its loop, router and limiter.
    void worker_main(std::uint32_t worker_index);

    /// Register the hook that closes a worker's uWS app. The hook is keyed
    /// by the dispatcher slot of that worker and is always invoked on the
    /// worker's own thread.
    void register_close_hook(std::size_t slot, Task close_hook);

    /// Remove a previously registered close hook.
    void unregister_close_hook(std::size_t slot);

    ServerConfig config_;
    LoopDispatcher dispatcher_;

    /// Per-worker hooks that close the worker's uWS app, indexed by the
    /// dispatcher's slot. Guarded by close_hooks_mutex_ because shutdown()
    /// reads them from the main thread while the workers register and
    /// unregister from their own threads.
    std::map<std::size_t, Task> close_hooks_;
    mutable std::mutex close_hooks_mutex_;

    /// The dispatcher slot each worker actually got from register_loop(),
    /// keyed by worker index. The slot is not guaranteed to equal the worker
    /// index: workers register concurrently, so the order depends on which
    /// worker wins the race. shutdown() has to post the close onto the real
    /// slot, otherwise the close lands on another worker's loop and the
    /// intended worker never leaves app.run().
    std::map<std::uint32_t, std::size_t> worker_slots_;

    /// Shared across workers: channel membership for the pub/sub broker.
    handlers::ChannelRegistry channel_registry_;

    /// Shared across workers: maps a worker index to its delivery hook.
    handlers::DeliveryRegistry delivery_registry_;

    std::vector<std::thread> workers_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<std::uint64_t> next_connection_id_{1};
};

} // namespace ws::server

#endif // WS_SERVER_WS_SERVER_HPP
