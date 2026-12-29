// DeliveryHook - Callback used to deliver a frame to a connection.
//
// The hook is invoked on the thread that owns the target connection, so it
// may call uWS APIs directly.

#ifndef WS_SERVER_HANDLERS_DELIVERY_HOOK_HPP
#define WS_SERVER_HANDLERS_DELIVERY_HOOK_HPP

#include <cstdint>
#include <functional>
#include <string_view>

namespace ws::handlers {

using DeliveryHook = std::function<void(std::uint64_t connection_id, std::uint16_t opcode,
                                         std::string_view payload)>;

} // namespace ws::handlers

#endif // WS_SERVER_HANDLERS_DELIVERY_HOOK_HPP
