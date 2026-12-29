// Socket - The uWS socket type used across the server.
//
// uWS instantiates its WebSocket template with the UserData type used by the
// upgrade path. This server uses SessionData as that UserData, so every
// socket pointer in the server has the same type.
//
// The alias lives in its own header so that the protocol and handler layers
// can name the socket type without pulling in the whole uWS App header.

#ifndef WS_SERVER_SOCKET_HPP
#define WS_SERVER_SOCKET_HPP

#include <uwebsockets/WebSocket.h>

#include "server/SessionData.hpp"

namespace ws::server {

/// The concrete socket type used by this server.
using Socket = uWS::WebSocket<false, true, SessionData>;

} // namespace ws::server

#endif // WS_SERVER_SOCKET_HPP
