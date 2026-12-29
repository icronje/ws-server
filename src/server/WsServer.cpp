#include "server/WsServer.hpp"

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryRegistry.hpp"
#include "handlers/EchoAndPubSub.hpp"
#include "protocol/FrameCodec.hpp"
#include "protocol/JsonEnvelope.hpp"
#include "protocol/MessageRouter.hpp"

#include <uwebsockets/App.h>

#include <spdlog/spdlog.h>

#include <chrono>
#include <cstdint>
#include <mutex>

namespace ws::server {

namespace {

/// Current wall-clock time in nanoseconds since the epoch.
std::uint64_t wall_clock_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

/// Build a framed message ready to be written to the socket.
std::string build_frame(const protocol::FrameCodec &codec, std::uint16_t opcode,
                        std::string_view payload) {
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');
    const auto written = codec.encode_frame(opcode, payload, buffer.data(), buffer.size());
    if (!written) {
        return {};
    }
    buffer.resize(*written);
    return buffer;
}

/// Send a framed message to a peer, if the peer is still open.
void send_frame(Socket *ws, const protocol::FrameCodec &codec, std::uint16_t opcode,
                std::string_view payload) {
    if (ws == nullptr) {
        return;
    }
    const std::string frame = build_frame(codec, opcode, payload);
    if (frame.empty()) {
        return;
    }
    ws->send(std::string_view(frame.data(), frame.size()), uWS::OpCode::BINARY);
}

/// Send a JSON error envelope and close the connection.
void send_error_and_close(Socket *ws, const protocol::FrameCodec &codec,
                          std::string_view code, std::string_view message,
                          std::uint16_t close_code = 1008) {
    send_frame(ws, codec, static_cast<std::uint16_t>(Opcode::Error),
               protocol::build_error_envelope(code, message));
    if (ws != nullptr) {
        ws->end(close_code, message);
    }
}

} // namespace

WsServer::WsServer(ServerConfig config) : config_(std::move(config)) {}

std::uint32_t WsServer::worker_count() const noexcept {
    if (config_.worker_threads > 0) {
        return config_.worker_threads;
    }
    const unsigned int hardware = std::thread::hardware_concurrency();
    return hardware == 0 ? 1U : hardware;
}

void WsServer::start() {
    if (running_.load(std::memory_order_acquire)) {
        return;
    }

    stopping_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    const std::uint32_t workers = worker_count();
    spdlog::info("Starting {} worker(s) on {}:{}", workers, config_.host, config_.port);

    workers_.reserve(workers);
    for (std::uint32_t i = 0; i < workers; ++i) {
        workers_.emplace_back(&WsServer::worker_main, this, i);
    }
}

void WsServer::register_close_hook(std::size_t slot, Task close_hook) {
    std::lock_guard<std::mutex> lock(close_hooks_mutex_);
    close_hooks_[slot] = std::move(close_hook);
}

void WsServer::unregister_close_hook(std::size_t slot) {
    std::lock_guard<std::mutex> lock(close_hooks_mutex_);
    close_hooks_.erase(slot);
}

void WsServer::shutdown() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    stopping_.store(true, std::memory_order_release);

    spdlog::info("Shutting down server");

    // A worker thread spends its whole life inside app.run(), which only
    // returns once the app is closed. Signalling the workers is therefore
    // not enough: the app has to be closed, or the join below would block
    // forever.
    //
    // Each app is closed on the thread that owns it, because closing a
    // uWS app touches its socket context and its listen sockets, which is
    // only safe from the owning thread. The close is therefore posted onto
    // each worker loop with defer_to_loop(), and the worker picks it up as
    // soon as it returns to its event loop.
    std::vector<std::size_t> slots;
    {
        // Snapshot the slots under the lock: a worker erases its own entry
        // when it exits, and shutdown() runs on the main thread.
        std::lock_guard<std::mutex> lock(close_hooks_mutex_);
        slots.reserve(worker_slots_.size());
        for (const auto &worker : worker_slots_) {
            slots.push_back(worker.second);
        }
    }

    for (const std::size_t slot : slots) {
        dispatcher_.defer_to_loop(slot, [this, slot]() {
            // Copy the hook out and release the lock before running it: the
            // hook closes the app, which makes app.run() return and the
            // worker call unregister_close_hook(), and that would deadlock
            // on a lock held across the call.
            Task hook;
            {
                std::lock_guard<std::mutex> lock(close_hooks_mutex_);
                const auto entry = close_hooks_.find(slot);
                if (entry != close_hooks_.end()) {
                    hook = entry->second;
                }
            }
            if (hook) {
                hook();
            }
        });
    }

    for (std::thread &worker : workers_) {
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

void WsServer::worker_main(std::uint32_t worker_index) {
    // Per-worker state: no locking is needed because a worker only touches
    // its own router, limiter and connection table.
    protocol::MessageRouter router;
    security::RateLimiter limiter(config_.rate_limit);
    security::AuthVerifier verifier(config_.auth);
    handlers::ConnectionTable connections;

    const protocol::FrameCodec codec(config_.max_payload_bytes);

    // Install this worker's delivery hook so that other workers can deliver
    // frames to connections owned by this worker. The hook is only ever
    // invoked on this worker's event loop (the publish handler posts onto the
    // owning worker's loop before calling it), so the captured references to
    // the worker-local tables stay valid and race-free.
    delivery_registry_.set_hook(
        worker_index,
        [&connections, &codec](std::uint64_t connection_id, std::uint16_t opcode,
                              std::string_view payload) {
            Socket *ws = connections.get(connection_id);
            if (ws == nullptr) {
                return;
            }
            send_frame(ws, codec, opcode, payload);
        });

    handlers::register_echo_handler(router);
    handlers::register_subscribe_handler(router, channel_registry_, worker_index);
    handlers::register_unsubscribe_handler(router, channel_registry_, worker_index);
    handlers::register_publish_handler(
        router, channel_registry_, dispatcher_, delivery_registry_, worker_index,
        [&connections, &codec](std::uint64_t connection_id, std::uint16_t opcode,
                              std::string_view payload) {
            Socket *ws = connections.get(connection_id);
            if (ws == nullptr) {
                return;
            }
            send_frame(ws, codec, opcode, payload);
        });

    uWS::App app;

    uWS::App::WebSocketBehavior<SessionData> behavior;

    behavior.maxPayloadLength = static_cast<unsigned int>(config_.max_payload_bytes);
    behavior.idleTimeout = static_cast<unsigned short>(
        std::min<std::uint64_t>(config_.idle_timeout_ms / 1000, 960));
    behavior.maxBackpressure = static_cast<unsigned int>(config_.backpressure_high_water_bytes);
    behavior.closeOnBackpressureLimit = true;
    behavior.resetIdleTimeoutOnSend = false;
    behavior.sendPingsAutomatically = true;

    // The upgrade handler runs before the WebSocket exists. It authenticates
    // the request (token from the Authorization header, a query parameter or
    // a cookie), builds the per-connection SessionData and hands it to uWS,
    // which copies it into the socket's user data slot.
    behavior.upgrade = [&limiter, &verifier, this](uWS::HttpResponse<false> *res,
                                                   uWS::HttpRequest *req,
                                                   struct us_socket_context_t *context) {
        const std::string_view sec_key = req->getHeader("sec-websocket-key");
        if (sec_key.length() != 24) {
            res->writeStatus("400 Bad Request")
                ->writeHeader("Content-Type", "text/plain")
                ->end("Invalid Sec-WebSocket-Key");
            return;
        }

        // Token sources, in priority order: the Authorization header, the
        // Sec-WebSocket-Protocol header and the ?token= query parameter.
        const std::string auth_header(req->getHeader("authorization"));
        const std::string ws_protocol(req->getHeader("sec-websocket-protocol"));
        const std::string query_token(req->getQuery("token"));

        // Authenticate. When authentication is disabled the connection is
        // accepted with read/write permissions.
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

        // Build the per-connection state.
        SessionData session;
        session.connection_id = next_connection_id_.fetch_add(1, std::memory_order_relaxed);
        session.account_id = auth.account_id;
        session.permissions_bitmask = auth.permissions_bitmask;
        session.connected_at_ns = wall_clock_ns();
        session.last_activity_ns = session.connected_at_ns;
        session.authenticated = auth.valid;
        limiter.init(session);

        // Hand the state to uWS. uWS copies it into the socket user data
        // slot; `ws->getUserData()` then yields this SessionData.
        const std::string_view extensions_header = req->getHeader("sec-websocket-extensions");

        res->upgrade<SessionData>(std::move(session), sec_key, ws_protocol,
                                  extensions_header, context);
    };

    // The connection table is filled from the open handler, which runs right
    // after a successful upgrade.
    behavior.open = [&connections, &codec](Socket *ws) {
        SessionData *session = ws->getUserData();
        if (session == nullptr) {
            ws->end(1011, "Missing session state");
            return;
        }
        connections.add(session->connection_id, ws);
        (void)codec;
    };

    behavior.message = [&router, &limiter, &codec](Socket *ws,
                                                   std::string_view message, uWS::OpCode op_code) {
        (void)op_code;

        SessionData *session = ws->getUserData();
        if (session == nullptr) {
            ws->end(1011, "Missing session state");
            return;
        }

        // The application protocol frames every message as
        // | opcode:u16 | payload_len:u32 | payload |, so the uWS payload is
        // parsed with the zero-copy frame codec.
        const auto frame = codec.parse_frame(message);
        if (!frame) {
            send_error_and_close(ws, codec, "BAD_FRAME", "Malformed frame", 1003);
            return;
        }

        // Rate limiting happens before dispatch.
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

    behavior.close = [&connections](Socket *ws,
                                    int status_code, std::string_view reason) {
        (void)status_code;
        (void)reason;
        SessionData *session = ws->getUserData();
        if (session != nullptr) {
            connections.remove(session->connection_id);
        }
    };

    app.ws<SessionData>("/*", std::move(behavior));

    app.listen(config_.host, static_cast<int>(config_.port),
               [this, worker_index](us_listen_socket_t *listen_socket) {
                   if (!listen_socket) {
                       spdlog::error("Worker {} failed to bind {}:{}", worker_index, config_.host,
                                     config_.port);
                       stopping_.store(true, std::memory_order_release);
                       return;
                   }
                   spdlog::info("Worker {} listening on {}:{}", worker_index, config_.host,
                                 config_.port);
               });

    // Register this worker's loop so other workers can post work onto it.
    uWS::Loop *loop = app.getLoop();

    // The dispatcher hands out a slot index. It is not guaranteed to be the
    // same as worker_index: workers register concurrently, so the slot order
    // depends on which worker wins the race. The slot has to be recorded and
    // used later, otherwise a close could be posted onto the wrong loop.
    const std::size_t slot = dispatcher_.register_loop(loop, worker_index);
    {
        std::lock_guard<std::mutex> lock(close_hooks_mutex_);
        worker_slots_[worker_index] = slot;
    }

    // Register the hook that shutdown() uses to stop this worker. The hook
    // runs on this worker's own thread, so closing the app here is safe:
    // us_socket_context_close() closes the listen socket and the connected
    // sockets, which removes the last poll and lets app.run() return.
    register_close_hook(slot, [&app]() { app.close(); });

    // The uWS event loop runs until the app is closed.
    app.run();

    dispatcher_.unregister_loop(loop);
    unregister_close_hook(slot);
    {
        std::lock_guard<std::mutex> lock(close_hooks_mutex_);
        worker_slots_.erase(worker_index);
    }
}

} // namespace ws::server
