// WsServer - Core server: configuration, registries, and worker pool orchestration.
//
// The server owns the configuration, shared registries (channels, delivery),
// and a WorkerPool that manages the worker threads and uWS event loops.
// Workers are configured via a hook that runs on each worker's thread.

#ifndef WS_SERVER_WS_SERVER_HPP
#define WS_SERVER_WS_SERVER_HPP

#include "server/LoopDispatcher.hpp"
#include "server/WorkerPool.hpp"

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryRegistry.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "security/AuthVerifier.hpp"
#include "security/RateLimiter.hpp"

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

    /// Channel settings.
    std::size_t max_subscriptions_per_session = 32;
    std::string namespace_ = "org";
};

/// The WebSocket server.
class WsServer {
public:
    /// Construct a server from a configuration.
    explicit WsServer(ServerConfig config);

    /// Non-copyable: the server owns threads and an event loop.
    WsServer(const WsServer&) = delete;
    WsServer& operator=(const WsServer&) = delete;

    /// Start the worker pool and begin listening.
    void start();

    /// Stop the server and join the worker threads.
    void shutdown();

    /// True while the server is running.
    bool running() const noexcept { return worker_pool_ && worker_pool_->running(); }

    /// The configuration in use.
    const ServerConfig& config() const noexcept { return config_; }

    /// Number of workers the server will run.
    std::uint32_t worker_count() const noexcept;

    /// The cross-thread dispatcher shared by the workers.
    LoopDispatcher& dispatcher() noexcept { return worker_pool_->dispatcher(); }

private:
    ServerConfig config_;

    /// Shared across workers: channel membership for the pub/sub broker.
    handlers::ChannelRegistry channel_registry_;

    /// Shared across workers: maps a worker index to its delivery hook.
    handlers::DeliveryRegistry delivery_registry_;

    /// Worker pool managing threads and uWS event loops.
    std::unique_ptr<WorkerPool> worker_pool_;

    std::atomic<bool> stopping_{false};
};

} // namespace ws::server

#endif // WS_SERVER_WS_SERVER_HPP
