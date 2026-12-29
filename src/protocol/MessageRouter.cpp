#include "MessageRouter.hpp"

namespace ws::protocol {

bool MessageRouter::register_handler(std::uint16_t opcode, MessageHandler handler) {
    if (opcode >= kOpcodeTableSize) {
        return false;
    }
    handlers_[opcode] = std::move(handler);
    return true;
}

bool MessageRouter::has_handler(std::uint16_t opcode) const noexcept {
    if (opcode >= kOpcodeTableSize) {
        return false;
    }
    return static_cast<bool>(handlers_[opcode]);
}

bool MessageRouter::route(std::uint16_t opcode,
                           server::SessionData &session,
                           std::string_view payload,
                           server::Socket *ws) {
    if (opcode >= kOpcodeTableSize) {
        return false;
    }

    const MessageHandler &handler = handlers_[opcode];
    if (!handler) {
        return false;
    }
    return handler(session, payload, ws);
}

void MessageRouter::unregister_handler(std::uint16_t opcode) noexcept {
    if (opcode >= kOpcodeTableSize) {
        return;
    }
    handlers_[opcode] = nullptr;
}

} // namespace ws::protocol
