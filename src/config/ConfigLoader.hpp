// ConfigLoader - Reads the server configuration from a JSON file.
//
// The loader maps config/server.json onto the ServerConfig struct. Unknown
// fields are ignored so that a configuration file may carry extra keys.

#ifndef WS_SERVER_CONFIG_CONFIG_LOADER_HPP
#define WS_SERVER_CONFIG_CONFIG_LOADER_HPP

#include <string>

#include "server/WsServer.hpp"

namespace ws::config {

/// Load the configuration from a JSON file.
///
/// Throws std::runtime_error when the file cannot be read or does not contain
/// valid JSON.
server::ServerConfig load_config(const std::string &path);

} // namespace ws::config

#endif // WS_SERVER_CONFIG_CONFIG_LOADER_HPP
