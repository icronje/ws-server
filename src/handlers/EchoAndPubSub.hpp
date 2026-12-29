// Echo and pub/sub message handlers.
//
// The handlers are registered on the worker-local MessageRouter:
//   * opcode kAppOpcodeBase + 0 -> echo the payload back to the sender
//   * opcode Subscribe           -> join a channel
//   * opcode Unsubscribe         -> leave a channel
//   * opcode kAppOpcodeBase + 1 -> publish to a channel
//
// Payloads of the pub/sub opcodes are JSON envelopes:
//   {"channel":"<name>","payload":"<text>"}
//
// Publishing fans out across workers. The ChannelRegistry records which worker
// owns each subscriber; delivery to a subscriber on another worker is posted
// onto that worker's event loop through the LoopDispatcher.
//
// The publish handler does not talk to uWS directly for fan-out. Instead it
// calls a Delivery hook, which the server installs per worker. The hook
// resolves the target connection and sends the frame on the correct thread.

#ifndef WS_SERVER_HANDLERS_ECHO_AND_PUBSUB_HPP
#define WS_SERVER_HANDLERS_ECHO_AND_PUBSUB_HPP

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryHook.hpp"
#include "protocol/MessageRouter.hpp"
#include "server/LoopDispatcher.hpp"
#include "server/SessionData.hpp"
#include "server/Socket.hpp"

namespace ws::handlers {

class DeliveryRegistry;

/// Opcode reserved for the echo handler.
inline constexpr std::uint16_t kEchoOpcode = server::kAppOpcodeBase;

/// Opcode reserved for the publish handler.
inline constexpr std::uint16_t kPublishOpcode = server::kAppOpcodeBase + 1;

/// Per-worker table of live connections.
///
/// Each worker owns one of these. It maps a connection id to the uWS socket so
/// that a message published on another worker can be delivered onto the
/// owning worker's event loop.
class ConnectionTable {
public:
    /// Register a connection with its socket.
    void add(std::uint64_t connection_id, server::Socket *ws);

    /// Remove a connection.
    void remove(std::uint64_t connection_id);

    /// The socket for a connection, or nullptr when it is gone.
    server::Socket *get(std::uint64_t connection_id) const;

    /// Number of registered connections.
    std::size_t size() const;

private:
    std::unordered_map<std::uint64_t, server::Socket *> connections_;
};

/// Register the echo handler on a router.
void register_echo_handler(protocol::MessageRouter &router);

/// Register the subscribe handler on a router.
void register_subscribe_handler(protocol::MessageRouter &router,
                                 ChannelRegistry &registry,
                                 std::uint32_t worker_index);

/// Register the unsubscribe handler on a router.
void register_unsubscribe_handler(protocol::MessageRouter &router,
                                   ChannelRegistry &registry,
                                   std::uint32_t worker_index);

/// Register the publish handler on a router.
///
/// `deliver_local` sends a frame to a connection on this worker.
/// `dispatcher` posts the delivery onto another worker's event loop.
void register_publish_handler(protocol::MessageRouter &router,
                               ChannelRegistry &registry,
                               server::LoopDispatcher &dispatcher,
                               const DeliveryRegistry &delivery_registry,
                               std::uint32_t worker_index,
                               DeliveryHook deliver_local);

} // namespace ws::handlers

#endif // WS_SERVER_HANDLERS_ECHO_AND_PUBSUB_HPP
