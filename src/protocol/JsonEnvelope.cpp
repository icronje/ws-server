#include "JsonEnvelope.hpp"

#include <nlohmann/json.hpp>

namespace ws::protocol {

namespace {

using json = nlohmann::json;

/// Escape a string into a JSON string literal (including the quotes).
std::string escape_json_string(std::string_view value) {
    json escaped = std::string(value);
    return escaped.dump();
}

} // namespace

std::optional<Envelope> parse_envelope(std::string_view json_text) {
    json document;
    try {
        document = json::parse(json_text);
    } catch (const json::parse_error &) {
        return std::nullopt;
    }

    if (!document.is_object()) {
        return std::nullopt;
    }
    if (!document.contains("channel") || !document["channel"].is_string()) {
        return std::nullopt;
    }

    Envelope envelope;
    envelope.channel = document["channel"].get<std::string>();
    if (document.contains("payload")) {
        const json &payload = document["payload"];
        if (payload.is_string()) {
            envelope.payload = payload.get<std::string>();
        } else {
            envelope.payload = payload.dump();
        }
    }
    return envelope;
}

std::string build_ack_envelope(std::string_view channel) {
    return "{\"type\":\"ack\",\"channel\":" + escape_json_string(channel) + "}";
}

std::string build_error_envelope(std::string_view code, std::string_view message) {
    return "{\"type\":\"error\",\"code\":" + escape_json_string(code) +
           ",\"message\":" + escape_json_string(message) + "}";
}

std::string build_event_envelope(std::string_view channel, std::string_view payload) {
    return "{\"type\":\"event\",\"channel\":" + escape_json_string(channel) +
           ",\"payload\":" + escape_json_string(payload) + "}";
}

} // namespace ws::protocol
