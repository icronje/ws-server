// JsonEnvelope - JSON request/response envelope helpers.
//
// The pub/sub opcodes carry a JSON envelope:
//   {"channel":"<name>","payload":"<text>"}
//
// The helpers here parse the envelope and build the response envelopes. They
// are the only place in the server that allocates on the message path, and
// they are used by the (comparatively cold) pub/sub path rather than by the
// echo hot path.

#ifndef WS_SERVER_PROTOCOL_JSON_ENVELOPE_HPP
#define WS_SERVER_PROTOCOL_JSON_ENVELOPE_HPP

#include <optional>
#include <string>
#include <string_view>

namespace ws::protocol {

/// A parsed pub/sub envelope.
struct Envelope {
    std::string channel;
    std::string payload;
};

/// Parse a pub/sub envelope.
///
/// Returns std::nullopt when the input is not valid JSON or lacks the
/// mandatory `channel` field.
std::optional<Envelope> parse_envelope(std::string_view json);

/// Build the envelope used to acknowledge a subscription.
std::string build_ack_envelope(std::string_view channel);

/// Build the envelope used to report an error.
std::string build_error_envelope(std::string_view code, std::string_view message);

/// Build the envelope carrying a published event.
std::string build_event_envelope(std::string_view channel, std::string_view payload);

} // namespace ws::protocol

#endif // WS_SERVER_PROTOCOL_JSON_ENVELOPE_HPP
