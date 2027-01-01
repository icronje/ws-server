#include "handlers/EchoAndPubSub.hpp"

#include "handlers/DeliveryRegistry.hpp"
#include "protocol/FrameCodec.hpp"
#include "protocol/JsonEnvelope.hpp"

#include <spdlog/spdlog.h>

#include <mutex>
#include <string_view>

namespace ws::handlers {

namespace {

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
                                spdlog::debug("Handler: echo conn_id={}, payload_size={}", 
                                    session.connection_id, payload.size());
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
                                spdlog::debug("Handler: subscribe conn_id={}, payload_size={}", 
                                    session.connection_id, payload.size());
                                
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    spdlog::warn("Handler: subscribe - invalid envelope conn_id={}", session.connection_id);
                                    send_error_and_close(ws, "BAD_REQUEST", "Invalid subscribe envelope");
                                    return false;
                                }

                                spdlog::debug("Handler: subscribe conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);
                                
                                const std::uint64_t hash = server::fnv1a64(envelope->channel.c_str());
                                if (!session.subscribe(hash)) {
                                    spdlog::warn("Handler: subscribe - limit reached conn_id={}", session.connection_id);
                                    send_error_and_close(ws, "SUBSCRIBE_FAILED", "Subscription limit reached");
                                    return false;
                                }

                                const ConnectionKey key{worker_index, session.connection_id};
                                registry.subscribe(envelope->channel, key);
                                spdlog::debug("Handler: subscribe - registered in registry conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);

                                send_frame(ws, static_cast<std::uint16_t>(server::Opcode::Ack),
                                           protocol::build_ack_envelope(envelope->channel));
                                spdlog::info("Handler: subscribe - success conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);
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
                                spdlog::debug("Handler: unsubscribe conn_id={}, payload_size={}", 
                                    session.connection_id, payload.size());
                                
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    spdlog::warn("Handler: unsubscribe - invalid envelope conn_id={}", session.connection_id);
                                    send_error_and_close(ws, "BAD_REQUEST", "Invalid unsubscribe envelope");
                                    return false;
                                }

                                spdlog::debug("Handler: unsubscribe conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);
                                
                                const std::uint64_t hash = server::fnv1a64(envelope->channel.c_str());
                                session.unsubscribe(hash);

                                const ConnectionKey key{worker_index, session.connection_id};
                                registry.unsubscribe(envelope->channel, key);
                                spdlog::debug("Handler: unsubscribe - removed from registry conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);

                                send_frame(ws, static_cast<std::uint16_t>(server::Opcode::Ack),
                                           protocol::build_ack_envelope(envelope->channel));
                                spdlog::info("Handler: unsubscribe - success conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);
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
                                spdlog::debug("Handler: publish conn_id={}, payload_size={}", 
                                    session.connection_id, payload.size());
                                
                                const auto envelope = protocol::parse_envelope(payload);
                                if (!envelope) {
                                    spdlog::warn("Handler: publish - invalid envelope conn_id={}", session.connection_id);
                                    send_error_and_close(ws, "BAD_REQUEST", "Invalid publish envelope");
                                    return false;
                                }

                                spdlog::debug("Handler: publish conn_id={}, channel='{}'", 
                                    session.connection_id, envelope->channel);
                                
                                if (!session.has_permission(server::kPermissionWrite)) {
                                    spdlog::warn("Handler: publish - permission denied conn_id={}, account_id={}", 
                                        session.connection_id, session.account_id);
                                    send_error_and_close(ws, "FORBIDDEN", "Publish permission required", 1008);
                                    return false;
                                }

                                spdlog::debug("Handler: publish - permission check passed conn_id={}", session.connection_id);

                                const std::string event =
                                    protocol::build_event_envelope(envelope->channel, envelope->payload);

                                std::size_t subscriber_count = 0;
                                for (const ConnectionKey &subscriber : registry.subscribers(envelope->channel)) {
                                    subscriber_count++;
                                    if (subscriber.worker_index == worker_index) {
                                        deliver_local(subscriber.connection_id, kPublishOpcode, event);
                                        continue;
                                    }

                                    const std::uint32_t target_worker = subscriber.worker_index;
                                    const std::uint64_t target_connection = subscriber.connection_id;
                                    const std::size_t target_slot = dispatcher.slot_for_worker(target_worker);
                                    if (target_slot == server::kInvalidSlot) {
                                        continue;
                                    }

                                    dispatcher.defer_to_loop(
                                        target_slot,
                                        [target_worker, target_connection, event, &delivery_registry]() {
                                            const DeliveryHook hook = delivery_registry.hook(target_worker);
                                            if (hook) {
                                                hook(target_connection, kPublishOpcode, event);
                                            }
                                        });
                                }
                                
                                spdlog::debug("Handler: publish - broadcast to {} subscribers conn_id={}, channel='{}'", 
                                    subscriber_count, session.connection_id, envelope->channel);
                                spdlog::info("Handler: publish - success conn_id={}, channel='{}', subscribers={}", 
                                    session.connection_id, envelope->channel, subscriber_count);
                                
                                return true;
                            });
}

} // namespace ws::handlers
