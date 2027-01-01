// WorkerPool - Worker lifecycle abstraction for the WebSocket server.
//
// The WorkerPool encapsulates all uWS threading concerns: thread spawning,
// event loop registration, uWS App lifecycle, close-hook wiring, and
// connection ID generation. WsServer depends on the WorkerPool interface,
// not the concrete implementation. This enables a FakeWorkerPool for fast,
// deterministic tests without uWS or threads.

#ifndef WS_SERVER_WORKER_POOL_HPP
#define WS_SERVER_WORKER_POOL_HPP

#include "server/LoopDispatcher.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Forward declarations for uWS types
namespace uWS {
class Loop;
template <bool, bool, typename> class WebSocket;
template <bool> class TemplatedApp;
using App = TemplatedApp<false>;  // Match uWS's actual typedef
} // namespace uWS

namespace ws::server {

struct WorkerPoolConfig {
    std::string host = "0.0.0.0";
    std::uint16_t port = 8080;
    std::uint32_t worker_threads = 0;
    std::size_t max_payload_bytes = 65536;
    std::uint64_t idle_timeout_ms = 300000;
    std::uint64_t handshake_timeout_ms = 10000;
    std::size_t backpressure_high_water_bytes = 1048576;
    std::size_t backpressure_low_water_bytes = 262144;
    std::uint64_t shutdown_timeout_ms = 10000;
    bool tls_enabled = false;
    std::string tls_cert_file;
    std::string tls_key_file;
    std::string tls_min_version = "TLSv1.2";
    std::vector<std::string> tls_cipher_suites;
    std::map<std::string, std::pair<std::string, std::string>> tls_sni_map;
    std::vector<std::string> tls_alpn_protocols{"http/1.1"};
};

class WorkerPool {
public:
    // The hook receives the uWS App instance so it can install all handlers
    using WorkerReadyHook = std::function<void(uWS::App&, uWS::Loop*, std::uint32_t worker_index)>;
    using ErrorHandler = std::function<void(std::uint32_t worker_index, std::string_view error)>;

    virtual ~WorkerPool() = default;
    virtual void start(WorkerReadyHook on_worker_ready, ErrorHandler on_error = {}) = 0;
    virtual void shutdown() = 0;
    virtual bool running() const = 0;
    virtual std::uint32_t worker_count() const = 0;
    virtual LoopDispatcher& dispatcher() = 0;
    virtual std::uint64_t next_connection_id() = 0;
};

/// Real implementation using uWS + threads
std::unique_ptr<WorkerPool> make_worker_pool(const WorkerPoolConfig&);

/// Test implementation: runs handlers synchronously, no threads, no uWS
std::unique_ptr<WorkerPool> make_fake_worker_pool(const WorkerPoolConfig&);

} // namespace ws::server

#endif // WS_SERVER_WORKER_POOL_HPP
