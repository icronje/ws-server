#include "server/WsServer.hpp"

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryRegistry.hpp"
#include "handlers/EchoAndPubSub.hpp"
#include "protocol/FrameCodec.hpp"
#include "protocol/JsonEnvelope.hpp"
#include "protocol/MessageRouter.hpp"
#include "security/AuthVerifier.hpp"
#include "security/RateLimiter.hpp"

#include <uwebsockets/App.h>

#include <spdlog/spdlog.h>

#include <chrono>
#include <cstdint>
#include <mutex>

namespace ws::server {

namespace {

std::uint64_t wall_clock_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

std::string build_frame(const protocol::FrameCodec& codec, std::uint16_t opcode,
                        std::string_view payload) {
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');
    const auto written = codec.encode_frame(opcode, payload, buffer.data(), buffer.size());
    if (!written) return {};
    buffer.resize(*written);
    return buffer;
}

void send_frame(Socket* ws, const protocol::FrameCodec& codec, std::uint16_t opcode,
                std::string_view payload) {
    if (ws == nullptr) return;
    const std::string frame = build_frame(codec, opcode, payload);
    if (frame.empty()) return;
    ws->send(std::string_view(frame.data(), frame.size()), uWS::OpCode::BINARY);
}

void send_error_and_close(Socket* ws, const protocol::FrameCodec& codec,
                          std::string_view code, std::string_view message,
                          std::uint16_t close_code = 1008) {
    send_frame(ws, codec, static_cast<std::uint16_t>(Opcode::Error),
               protocol::build_error_envelope(code, message));
    if (ws != nullptr) {
        ws->end(close_code, message);
    }
}

} // namespace

WsServer::WsServer(ServerConfig config) : config_(std::move(config)) {
    WorkerPoolConfig pool_config;
    pool_config.host = config_.host;
    pool_config.port = config_.port;
    pool_config.worker_threads = config_.worker_threads;
    pool_config.max_payload_bytes = config_.max_payload_bytes;
    pool_config.idle_timeout_ms = config_.idle_timeout_ms;
    pool_config.handshake_timeout_ms = config_.handshake_timeout_ms;
    pool_config.backpressure_high_water_bytes = config_.backpressure_high_water_bytes;
    pool_config.backpressure_low_water_bytes = config_.backpressure_low_water_bytes;
    pool_config.shutdown_timeout_ms = config_.shutdown_timeout_ms;
    pool_config.tls_enabled = config_.tls_enabled;
    pool_config.tls_cert_file = config_.tls_cert_file;
    pool_config.tls_key_file = config_.tls_key_file;
    pool_config.tls_min_version = config_.tls_min_version;
    pool_config.tls_cipher_suites = config_.tls_cipher_suites;
    pool_config.tls_sni_map = config_.tls_sni_map;
    pool_config.tls_alpn_protocols = config_.tls_alpn_protocols;

    worker_pool_ = make_worker_pool(pool_config);
}

std::uint32_t WsServer::worker_count() const noexcept {
    return worker_pool_ ? worker_pool_->worker_count() : 0;
}

void WsServer::start() {
    if (running()) return;

    stopping_.store(false, std::memory_order_release);

    // WorkerReadyHook: installs all per-worker handlers and state
    auto on_worker_ready = [this](uWS::App& app, uWS::Loop* loop, std::uint32_t worker_index) {
        (void)loop; // loop is available if needed for advanced use cases

        // Per-worker state: no locking needed because a worker only touches
        // its own router, limiter and connection table.
        protocol::MessageRouter router;
        security::RateLimiter limiter(config_.rate_limit);
        security::AuthVerifier verifier(config_.auth);
        handlers::ConnectionTable connections;

        const protocol::FrameCodec codec(config_.max_payload_bytes);

        // Install this worker's delivery hook so that other workers can deliver
        // frames to connections owned by this worker.
        delivery_registry_.set_hook(
            worker_index,
            [&connections, &codec](std::uint64_t connection_id, std::uint16_t opcode,
                                  std::string_view payload) {
                Socket* ws = connections.get(connection_id);
                if (ws == nullptr) return;
                send_frame(ws, codec, opcode, payload);
            });

        handlers::register_echo_handler(router);
        handlers::register_subscribe_handler(router, channel_registry_, worker_index);
        handlers::register_unsubscribe_handler(router, channel_registry_, worker_index);
        handlers::register_publish_handler(
            router, channel_registry_, worker_pool_->dispatcher(), delivery_registry_, worker_index,
            [&connections, &codec](std::uint64_t connection_id, std::uint16_t opcode,
                                  std::string_view payload) {
                Socket* ws = connections.get(connection_id);
                if (ws == nullptr) return;
                send_frame(ws, codec, opcode, payload);
            });

        uWS::App::WebSocketBehavior<SessionData> behavior;

        behavior.maxPayloadLength = static_cast<unsigned int>(config_.max_payload_bytes);
        behavior.idleTimeout = static_cast<unsigned short>(
            std::min<std::uint64_t>(config_.idle_timeout_ms / 1000, 960));
        behavior.maxBackpressure = static_cast<unsigned int>(config_.backpressure_high_water_bytes);
        behavior.closeOnBackpressureLimit = true;
        behavior.resetIdleTimeoutOnSend = false;
        behavior.sendPingsAutomatically = true;

        // The upgrade handler runs before the WebSocket exists. It authenticates
        // the request, builds the per-connection SessionData and hands it to uWS.
        behavior.upgrade = [&limiter, &verifier, this, worker_index](uWS::HttpResponse<false>* res,
                                                                       uWS::HttpRequest* req,
                                                                       struct us_socket_context_t* context) {
            const std::string_view sec_key = req->getHeader("sec-websocket-key");
            if (sec_key.length() != 24) {
                res->writeStatus("400 Bad Request")
                    ->writeHeader("Content-Type", "text/plain")
                    ->end("Invalid Sec-WebSocket-Key");
                return;
            }

            // Token sources, in priority order
            const std::string auth_header(req->getHeader("authorization"));
            const std::string ws_protocol(req->getHeader("sec-websocket-protocol"));
            const std::string query_token(req->getQuery("token"));

            // Authenticate
            security::AuthResult auth;
            if (!config_.auth.enabled) {
                auth.valid = true;
                auth.account_id = 0;
                auth.permissions_bitmask = kPermissionRead | kPermissionWrite;
            } else {
                auth = verifier.verify_upgrade(auth_header, ws_protocol, query_token);
            }

            if (!auth.valid) {
                res->writeStatus("401 Unauthorized")
                    ->writeHeader("Content-Type", "application/json")
                    ->end(protocol::build_error_envelope("UNAUTHORIZED", auth.error));
                return;
            }

            // Build the per-connection state
            SessionData session;
            session.connection_id = worker_pool_->next_connection_id();
            session.account_id = auth.account_id;
            session.permissions_bitmask = auth.permissions_bitmask;
            session.connected_at_ns = wall_clock_ns();
            session.last_activity_ns = session.connected_at_ns;
            session.authenticated = auth.valid;
            limiter.init(session);

            const std::string_view extensions_header = req->getHeader("sec-websocket-extensions");

            res->upgrade<SessionData>(std::move(session), sec_key, ws_protocol,
                                      extensions_header, context);
        };

        // The connection table is filled from the open handler
        behavior.open = [&connections, &codec](Socket* ws) {
            SessionData* session = ws->getUserData();
            if (session == nullptr) {
                ws->end(1011, "Missing session state");
                return;
            }
            connections.add(session->connection_id, ws);
            (void)codec;
        };

        behavior.message = [&router, &limiter, &codec](Socket* ws,
                                                       std::string_view message, uWS::OpCode op_code) {
            (void)op_code;

            SessionData* session = ws->getUserData();
            if (session == nullptr) {
                ws->end(1011, "Missing session state");
                return;
            }

            const auto frame = codec.parse_frame(message);
            if (!frame) {
                send_error_and_close(ws, codec, "BAD_FRAME", "Malformed frame", 1003);
                return;
            }

            // Rate limiting happens before dispatch
            if (!limiter.try_consume(*session)) {
                send_error_and_close(ws, codec, "RATE_LIMITED", "Rate limit exceeded", 4008);
                return;
            }

            ++session->messages_received;
            session->bytes_received += message.size();
            session->last_activity_ns = wall_clock_ns();

            if (!router.route(frame->opcode, *session, frame->payload, ws)) {
                send_error_and_close(ws, codec, "UNKNOWN_OPCODE", "Unknown opcode", 1003);
            }
        };

        behavior.close = [&connections](Socket* ws,
                                        int status_code, std::string_view reason) {
            (void)status_code;
            (void)reason;
            SessionData* session = ws->getUserData();
            if (session != nullptr) {
                connections.remove(session->connection_id);
            }
        };

        app.ws<SessionData>("/*", std::move(behavior));
    };

    // Error handler for worker startup failures
    auto on_error = [this](std::uint32_t worker_index, std::string_view error) {
        spdlog::error("Worker {} error: {}", worker_index, error);
        stopping_.store(true, std::memory_order_release);
    };

    worker_pool_->start(on_worker_ready, on_error);
}

void WsServer::shutdown() {
    if (!running()) return;
    stopping_.store(true, std::memory_order_release);
    spdlog::info("Shutting down server");
    worker_pool_->shutdown();
}

} // namespace ws::server
