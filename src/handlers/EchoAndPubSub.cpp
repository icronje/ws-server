#include "handlers/EchoAndPubSub.hpp"

#include "handlers/DeliveryRegistry.hpp"
#include "protocol/FrameCodec.hpp"
#include "protocol/JsonEnvelope.hpp"

#include <spdlog/spdlog.h>

#include <mutex>
#include <string_view>

namespace ws::handlers {

namespace {

/// Build a frame buffer big enough for a payload plus the frame header.
std::string build_frame(std::uint16_t opcode, std::string_view payload) {
    protocol::FrameCodec codec;
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');

    const auto written = codec.encode_frame(opcode, payload, buffer.data(), buffer.size());
    if (!written) {
        return {};
    }
    buffer.resize(*written);
    return buffer;
}

/// Send a frame to a peer, if the peer is still open.
void send_frame(server::Socket *ws, std::uint16_t opcode, std::string_view payload) {
    if (ws == nullptr) {
        return;
    }
    std::string frame = build_frame(opcode, payload);
    if (frame.empty()) {
        return;
    }
    ws->send(std::string_view(frame.data(), frame.size()), uWS::OpCode::BINARY);
}

/// Send a JSON error envelope and close the connection with the given code.
void send_error_and_close(server::Socket *ws, std::string_view code,
                          std::string_view message, std::uint16_t close_code = 1008) {
    send_frame(ws, static_cast<std::uint16_t>(server::Opcode::Error),
               protocol::build_error_envelope(code, message));
    if (ws != nullptr) {
        ws->end(close_code, message);
    }
}

} // namespace

void ConnectionTable::add(std::uint64_t connection_id, server::Socket *ws) {
    connections_[connection_id] = ws;
}

void ConnectionTable::remove(std::uint64_t connection_id) {
    connections_.erase(connection_id);
}

server::Socket *ConnectionTable::get(std::uint64_t connection_id) const {
    const auto it = connections_.find(connection_id);
    return it == connections_.end() ? nullptr : it->second;
}

std::size_t ConnectionTable::size() const {
    return connections_.size();
}

void register_echo_handler(protocol::MessageRouter &router) {
    router.register_handler(kEchoOpcode,
                            [](server::SessionData &session, std::string_view payload,
                               server::Socket *ws) -> bool {
                                (void)session;
                                // The echo hot path copies the payload into a
                                // frame buffer and sends it straight back.
                                send_frame(ws, kEchoOpcode, payload);
                                return true;
                            });
}

void register_subscribe_handler(protocol::MessageRouter &router,
                                 ChannelRegistry &registry,
                                 std::uint32_t worker_index) {
    router.register_handler(static_cast<std::uint16_t>(server::Opcode::Subscribe),
                            [&registry, worker_index](server::SessionData &session,
                                                     std::string_view payload,
                                                     server::Socket *ws) -> bool {
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    send_error_and_close(ws, "BAD_REQUEST",
                                                         "Invalid subscribe envelope");
                                    return false;
                                }

                                const std::uint64_t hash = server::fnv1a64(envelope->channel.c_str());
                                if (!session.subscribe(hash)) {
                                    send_error_and_close(ws, "SUBSCRIBE_FAILED",
                                                         "Subscription limit reached");
                                    return false;
                                }

                                const ConnectionKey key{worker_index, session.connection_id};
                                registry.subscribe(envelope->channel, key);

                                send_frame(ws, static_cast<std::uint16_t>(server::Opcode::Ack),
                                           protocol::build_ack_envelope(envelope->channel));
                                return true;
                            });
}

void register_unsubscribe_handler(protocol::MessageRouter &router,
                                   ChannelRegistry &registry,
                                   std::uint32_t worker_index) {
    router.register_handler(static_cast<std::uint16_t>(server::Opcode::Unsubscribe),
                            [&registry, worker_index](server::SessionData &session,
                                                     std::string_view payload,
                                                     server::Socket *ws) -> bool {
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    send_error_and_close(ws, "BAD_REQUEST",
                                                         "Invalid unsubscribe envelope");
                                    return false;
                                }

                                const std::uint64_t hash = server::fnv1a64(envelope->channel.c_str());
                                session.unsubscribe(hash);

                                const ConnectionKey key{worker_index, session.connection_id};
                                registry.unsubscribe(envelope->channel, key);

                                send_frame(ws, static_cast<std::uint16_t>(server::Opcode::Ack),
                                           protocol::build_ack_envelope(envelope->channel));
                                return true;
                            });
}

void register_publish_handler(protocol::MessageRouter &router,
                               ChannelRegistry &registry,
                               server::LoopDispatcher &dispatcher,
                               const DeliveryRegistry &delivery_registry,
                               std::uint32_t worker_index,
                               DeliveryHook deliver_local) {
    router.register_handler(kPublishOpcode,
                            [&registry, &dispatcher, &delivery_registry, worker_index,
                             deliver_local](server::SessionData &session, std::string_view payload,
                                            server::Socket *ws) -> bool {
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    send_error_and_close(ws, "BAD_REQUEST",
                                                         "Invalid publish envelope");
                                    return false;
                                }

                                if (!session.has_permission(server::kPermissionWrite)) {
                                    send_error_and_close(ws, "FORBIDDEN",
                                                         "Publish permission required", 1008);
                                    return false;
                                }

                                const std::string event =
                                    protocol::build_event_envelope(envelope->channel,
                                                                  envelope->payload);

                                // Fan out to every subscriber of the channel.
                                for (const ConnectionKey &subscriber :
                                     registry.subscribers(envelope->channel)) {
                                    if (subscriber.worker_index == worker_index) {
                                        // Local delivery: the hook resolves the
                                        // socket from this worker's table.
                                        deliver_local(subscriber.connection_id, kPublishOpcode,
                                                      event);
                                        continue;
                                    }

                                    // Cross-worker delivery: post the frame onto
                                    // the owning worker's event loop. The
                                    // receiving worker resolves the connection
                                    // from its own table via the hook that the
                                    // server installs for that worker.
                                    const std::uint32_t target_worker = subscriber.worker_index;
                                    const std::uint64_t target_connection = subscriber.connection_id;

                                    // defer_to_loop() takes a dispatcher *slot*,
                                    // not a worker index. Workers register
                                    // concurrently, so the slot a worker got is
                                    // a permutation of the worker indexes and
                                    // the two must not be used
                                    // interchangeably. Resolve the
                                    // subscriber's worker index to its real
                                    // slot before posting, otherwise the
                                    // event is delivered onto the wrong
                                    // worker's loop and the subscriber never
                                    // sees it.
                                    const std::size_t target_slot =
                                        dispatcher.slot_for_worker(target_worker);
                                    if (target_slot ==
                                        server::kInvalidSlot) {
                                        // The owning worker is gone; drop
                                        // this subscriber's event instead of
                                        // posting it to an arbitrary loop.
                                        continue;
                                    }

                                    dispatcher.defer_to_loop(
                                        target_slot,
                                        [target_worker, target_connection, event,
                                         &delivery_registry]() {
                                            // Resolve the hook of the receiving
                                            // worker at execution time: the
                                            // registry is filled at startup.
                                            const DeliveryHook hook =
                                                delivery_registry.hook(target_worker);
                                            if (hook) {
                                                hook(target_connection, kPublishOpcode, event);
                                            }
                                        });
                                }

                                return true;
                            });
}

} // namespace ws::handlers
