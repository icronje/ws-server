// MessageRouter - Opcode to handler dispatch table.
//
// The router owns a fixed-size table of 256 handler slots indexed by opcode.
// A route() call for an unregistered opcode returns false so the caller can
// reply with an Error frame and close the connection.
//
// The router is not internally synchronised: each worker owns its own router
// instance, and a router is only touched from that worker's event loop
// thread.

#ifndef WS_SERVER_PROTOCOL_MESSAGE_ROUTER_HPP
#define WS_SERVER_PROTOCOL_MESSAGE_ROUTER_HPP

#include <array>
#include <cstdint>
#include <functional>
#include <string_view>

#include "server/SessionData.hpp"
#include "server/Socket.hpp"

namespace ws::protocol {

/// A message handler.
///
/// Returns true when the message was handled, false when the handler could
/// not process it (unknown opcode semantics).
using MessageHandler =
    std::function<bool(server::SessionData &, std::string_view, server::Socket *)>;

/// Number of opcodes addressable by the dispatch table.
inline constexpr std::size_t kOpcodeTableSize = 256;

class MessageRouter {
public:
    MessageRouter() = default;

    /// Register the handler for an opcode.
    ///
    /// Returns false if the opcode is out of range. Re-registering an opcode
    /// replaces the previous handler.
    bool register_handler(std::uint16_t opcode, MessageHandler handler);

    /// True if a handler is registered for the opcode.
    bool has_handler(std::uint16_t opcode) const noexcept;

    /// Dispatch a message to the handler registered for `opcode`.
    ///
    /// Returns false if no handler is registered for the opcode, or if the
    /// handler itself reported that it could not handle the message.
    bool route(std::uint16_t opcode,
               server::SessionData &session,
               std::string_view payload,
               server::Socket *ws);

    /// Remove the handler registered for an opcode.
    void unregister_handler(std::uint16_t opcode) noexcept;

private:
    std::array<MessageHandler, kOpcodeTableSize> handlers_{};
};

} // namespace ws::protocol

#endif // WS_SERVER_PROTOCOL_MESSAGE_ROUTER_HPP
