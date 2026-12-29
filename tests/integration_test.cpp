// Unit test suite for the WebSocket server.
//
// Covers the building blocks of the server:
//   * FrameCodec    - encode/decode roundtrip, oversized payloads, incomplete
//                     frames, JSON envelopes
//   * RateLimiter   - burst, refill, configurable parameters, reset
//   * MessageRouter - dispatch, unknown opcodes
//   * SessionData   - layout guarantees, subscription handling
//   * AuthVerifier  - token extraction priority, claim validation
//   * FNV1a64       - stability and distribution
//   * ChannelRegistry - subscribe/unsubscribe bookkeeping

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include "handlers/ChannelRegistry.hpp"
#include "handlers/DeliveryRegistry.hpp"
#include "protocol/FrameCodec.hpp"
#include "protocol/JsonEnvelope.hpp"
#include "protocol/MessageRouter.hpp"
#include "security/AuthVerifier.hpp"
#include "security/RateLimiter.hpp"
#include "server/SessionData.hpp"

#include <openssl/hmac.h>

#include <chrono>
#include <optional>
#include <string>
#include <thread>
#include <type_traits>

using namespace ws;

namespace {

/// Base64url-encode a byte string (used to build test JWTs).
std::string base64url_encode(const std::string &input) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::string out;
    std::uint32_t accumulator = 0;
    int bits = 0;

    for (const unsigned char byte : input) {
        accumulator = (accumulator << 8) | byte;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kAlphabet[(accumulator >> bits) & 0x3FU]);
        }
    }
    if (bits > 0) {
        out.push_back(kAlphabet[(accumulator << (6 - bits)) & 0x3FU]);
    }
    return out;
}

/// Base64url-encode a raw byte string.
std::string base64url_encode_bytes(const unsigned char *data, std::size_t size) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::string out;
    std::uint32_t accumulator = 0;
    int bits = 0;

    for (std::size_t i = 0; i < size; ++i) {
        accumulator = (accumulator << 8) | data[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kAlphabet[(accumulator >> bits) & 0x3FU]);
        }
    }
    if (bits > 0) {
        out.push_back(kAlphabet[(accumulator << (6 - bits)) & 0x3FU]);
    }
    return out;
}

/// HMAC-SHA256 of a string, base64url encoded (the format AuthVerifier expects).
std::string hmac_sha256_b64(const std::string &secret, const std::string &message) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char *>(message.data()), message.size(), digest, &length);

    return base64url_encode_bytes(digest, length);
}

/// Build a signed HS256 JWT with the given claims.
///
/// `exp_offset_seconds` sets the `exp` claim relative to now. When it is
/// `std::nullopt`, no `exp` claim is added at all.
std::string make_hs256_token(const std::string &secret, const std::string &claims_json,
                              std::optional<std::int64_t> exp_offset_seconds = 3600) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    nlohmann::json claims = nlohmann::json::parse(claims_json);
    if (exp_offset_seconds.has_value() && !claims.contains("exp")) {
        claims["exp"] = now + *exp_offset_seconds;
    }
    claims["iat"] = now;

    const std::string header = base64url_encode(R"({"alg":"HS256","typ":"JWT"})");
    const std::string claims_b64 = base64url_encode(claims.dump());
    const std::string signing_input = header + "." + claims_b64;

    // The signature is computed over the signing input and base64url encoded.
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char *>(signing_input.data()), signing_input.size(),
         digest, &length);

    std::string raw(reinterpret_cast<const char *>(digest), length);
    return signing_input + "." + base64url_encode(raw);
}

} // namespace

// ---------------------------------------------------------------------------
// SessionData
// ---------------------------------------------------------------------------
TEST_CASE("SessionData is trivially copyable and standard layout", "[sessiondata]") {
    STATIC_REQUIRE(std::is_trivially_copyable_v<server::SessionData>);
    STATIC_REQUIRE(std::is_standard_layout_v<server::SessionData>);
    STATIC_REQUIRE(sizeof(server::SessionData) <= 256);
}

TEST_CASE("SessionData subscription set behaves like a set", "[sessiondata]") {
    server::SessionData session;
    const std::uint64_t channel = server::fnv1a64("room-1");

    REQUIRE(session.subscription_count == 0);
    REQUIRE_FALSE(session.is_subscribed(channel));

    REQUIRE(session.subscribe(channel));
    REQUIRE(session.subscription_count == 1);
    REQUIRE(session.is_subscribed(channel));

    // Subscribing twice is rejected: the set stays a set.
    REQUIRE_FALSE(session.subscribe(channel));
    REQUIRE(session.subscription_count == 1);

    REQUIRE(session.unsubscribe(channel));
    REQUIRE(session.subscription_count == 0);
    REQUIRE_FALSE(session.is_subscribed(channel));

    // Unsubscribing something that was never subscribed fails.
    REQUIRE_FALSE(session.unsubscribe(channel));
}

TEST_CASE("SessionData enforces the subscription limit", "[sessiondata]") {
    server::SessionData session;
    for (std::size_t i = 0; i < server::kMaxSubscriptions; ++i) {
        REQUIRE(session.subscribe(static_cast<std::uint64_t>(i) + 1));
    }
    REQUIRE(session.subscription_count == server::kMaxSubscriptions);

    // The next subscription is rejected: the array is full.
    REQUIRE_FALSE(session.subscribe(9999));
    REQUIRE(session.subscription_count == server::kMaxSubscriptions);
}

TEST_CASE("SessionData permission bits", "[sessiondata]") {
    server::SessionData session;
    REQUIRE_FALSE(session.has_permission(server::kPermissionRead));

    session.permissions_bitmask = server::kPermissionRead | server::kPermissionWrite;
    REQUIRE(session.has_permission(server::kPermissionRead));
    REQUIRE(session.has_permission(server::kPermissionWrite));
}

// ---------------------------------------------------------------------------
// FNV1a64
// ---------------------------------------------------------------------------
TEST_CASE("FNV1a64 is stable and distinguishes inputs", "[fnv]") {
    const std::uint64_t a = server::fnv1a64("hello");
    const std::uint64_t b = server::fnv1a64("hello");
    const std::uint64_t c = server::fnv1a64("hellp");

    REQUIRE(a == b);
    REQUIRE(a != c);
    REQUIRE(a == server::fnv1a64("hello", 5));
}

TEST_CASE("FNV1a64 handles the empty string and nullptr", "[fnv]") {
    REQUIRE(server::fnv1a64("") == 14695981039346656037ULL);
    REQUIRE(server::fnv1a64(static_cast<const char *>(nullptr)) == 14695981039346656037ULL);
}

// ---------------------------------------------------------------------------
// FrameCodec
// ---------------------------------------------------------------------------
TEST_CASE("FrameCodec roundtrips a frame", "[framecodec]") {
    protocol::FrameCodec codec;

    const std::string payload = "the quick brown fox";
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');

    const auto written = codec.encode_frame(16, payload, buffer.data(), buffer.size());
    REQUIRE(written.has_value());
    REQUIRE(*written == protocol::FrameCodec::frame_size(payload.size()));
    REQUIRE(buffer.size() == *written);

    const auto parsed = codec.parse_frame(buffer);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->opcode == 16);
    REQUIRE(parsed->payload == payload);
}

TEST_CASE("FrameCodec roundtrips an empty payload", "[framecodec]") {
    protocol::FrameCodec codec;

    std::string buffer(protocol::FrameCodec::frame_size(0), '\0');
    const auto written = codec.encode_frame(0, "", buffer.data(), buffer.size());
    REQUIRE(written.has_value());

    const auto parsed = codec.parse_frame(buffer);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->opcode == 0);
    REQUIRE(parsed->payload.empty());
}

TEST_CASE("FrameCodec rejects an oversized payload", "[framecodec]") {
    protocol::FrameCodec codec(16);

    const std::string payload(17, 'x');
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');

    REQUIRE_FALSE(codec.encode_frame(16, payload, buffer.data(), buffer.size()).has_value());
}

TEST_CASE("FrameCodec rejects a frame whose buffer is too small", "[framecodec]") {
    protocol::FrameCodec codec;

    const std::string payload = "0123456789";
    std::string buffer(4, '\0');

    REQUIRE_FALSE(codec.encode_frame(16, payload, buffer.data(), buffer.size()).has_value());
}

TEST_CASE("FrameCodec detects an incomplete frame", "[framecodec]") {
    protocol::FrameCodec codec;

    const std::string payload = "hello";
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');
    const auto written = codec.encode_frame(16, payload, buffer.data(), buffer.size());
    REQUIRE(written.has_value());

    // A buffer shorter than the header is incomplete.
    REQUIRE_FALSE(codec.parse_frame(buffer.substr(0, 3)).has_value());
    // A buffer with a complete header but a truncated payload is incomplete.
    REQUIRE_FALSE(codec.parse_frame(buffer.substr(0, buffer.size() - 1)).has_value());
    // The full buffer parses.
    REQUIRE(codec.parse_frame(buffer).has_value());
}

TEST_CASE("FrameCodec rejects a frame declaring an oversized payload", "[framecodec]") {
    protocol::FrameCodec codec(64);

    // Hand-build a header that claims a 4096-byte payload.
    std::string buffer;
    buffer.push_back(static_cast<char>(16 & 0xFF));
    buffer.push_back(static_cast<char>((16 >> 8) & 0xFF));
    buffer.push_back(static_cast<char>(0x00));
    buffer.push_back(static_cast<char>(0x10));
    buffer.push_back(static_cast<char>(0x00));
    buffer.push_back(static_cast<char>(0x00));

    REQUIRE_FALSE(codec.parse_frame(buffer).has_value());
}

TEST_CASE("FrameCodec parses a JSON envelope payload", "[framecodec][json]") {
    protocol::FrameCodec codec;

    const std::string payload = R"({"channel":"room-1","payload":"hi"})";
    std::string buffer(protocol::FrameCodec::frame_size(payload.size()), '\0');
    const auto written = codec.encode_frame(16, payload, buffer.data(), buffer.size());
    REQUIRE(written.has_value());

    const auto parsed = codec.parse_frame(buffer);
    REQUIRE(parsed.has_value());

    const auto envelope = protocol::parse_envelope(parsed->payload);
    REQUIRE(envelope.has_value());
    REQUIRE(envelope->channel == "room-1");
    REQUIRE(envelope->payload == "hi");
}

// ---------------------------------------------------------------------------
// JSON envelopes
// ---------------------------------------------------------------------------
TEST_CASE("JsonEnvelope parses a valid envelope", "[json]") {
    const auto envelope = protocol::parse_envelope(R"({"channel":"a","payload":"b"})");
    REQUIRE(envelope.has_value());
    REQUIRE(envelope->channel == "a");
    REQUIRE(envelope->payload == "b");
}

TEST_CASE("JsonEnvelope rejects malformed input", "[json]") {
    REQUIRE_FALSE(protocol::parse_envelope("not json").has_value());
    REQUIRE_FALSE(protocol::parse_envelope("[]").has_value());
    REQUIRE_FALSE(protocol::parse_envelope(R"({"payload":"b"})").has_value());
    REQUIRE_FALSE(protocol::parse_envelope(R"({"channel":42})").has_value());
}

TEST_CASE("JsonEnvelope builders produce valid JSON", "[json]") {
    const auto ack = nlohmann::json::parse(protocol::build_ack_envelope("room-1"));
    REQUIRE(ack["type"] == "ack");
    REQUIRE(ack["channel"] == "room-1");

    const auto error = nlohmann::json::parse(protocol::build_error_envelope("BAD", "nope"));
    REQUIRE(error["type"] == "error");
    REQUIRE(error["code"] == "BAD");
    REQUIRE(error["message"] == "nope");

    const auto event = nlohmann::json::parse(protocol::build_event_envelope("room-1", "payload"));
    REQUIRE(event["type"] == "event");
    REQUIRE(event["channel"] == "room-1");
    REQUIRE(event["payload"] == "payload");
}

// ---------------------------------------------------------------------------
// RateLimiter
// ---------------------------------------------------------------------------
TEST_CASE("RateLimiter starts with a full burst", "[ratelimiter]") {
    security::RateLimitConfig config;
    config.tokens_per_second = 10.0;
    config.burst_capacity = 5.0;
    config.refill_interval_ms = 10;

    security::RateLimiter limiter(config);
    server::SessionData session;
    limiter.init(session);

    REQUIRE(session.rate_tokens == 5.0);

    for (int i = 0; i < 5; ++i) {
        REQUIRE(limiter.try_consume(session));
    }
    REQUIRE_FALSE(limiter.try_consume(session));
}

TEST_CASE("RateLimiter refuses to consume before the refill interval", "[ratelimiter]") {
    security::RateLimitConfig config;
    config.tokens_per_second = 1000.0;
    config.burst_capacity = 2.0;
    config.refill_interval_ms = 10000; // effectively no refill during the test

    security::RateLimiter limiter(config);
    server::SessionData session;
    limiter.init(session);

    REQUIRE(limiter.try_consume(session));
    REQUIRE(limiter.try_consume(session));
    REQUIRE_FALSE(limiter.try_consume(session));
}

TEST_CASE("RateLimiter refills tokens over time", "[ratelimiter]") {
    security::RateLimitConfig config;
    config.tokens_per_second = 1000.0;
    config.burst_capacity = 2.0;
    config.refill_interval_ms = 1;

    security::RateLimiter limiter(config);
    server::SessionData session;
    limiter.init(session);

    REQUIRE(limiter.try_consume(session));
    REQUIRE(limiter.try_consume(session));
    REQUIRE_FALSE(limiter.try_consume(session));

    // Wait long enough for the bucket to refill.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    REQUIRE(limiter.try_consume(session));
    REQUIRE(limiter.try_consume(session));
}

TEST_CASE("RateLimiter reset refills the bucket", "[ratelimiter]") {
    security::RateLimitConfig config;
    config.tokens_per_second = 1.0;
    config.burst_capacity = 3.0;
    config.refill_interval_ms = 10000;

    security::RateLimiter limiter(config);
    server::SessionData session;
    limiter.init(session);

    REQUIRE(limiter.try_consume(session));
    REQUIRE(limiter.try_consume(session));
    REQUIRE(limiter.try_consume(session));
    REQUIRE_FALSE(limiter.try_consume(session));

    limiter.reset(session);
    REQUIRE(session.rate_tokens == 3.0);
    REQUIRE(limiter.try_consume(session));
}

TEST_CASE("RateLimiter honours the configured burst size", "[ratelimiter]") {
    security::RateLimitConfig config;
    config.tokens_per_second = 5.0;
    config.burst_capacity = 10.0;
    config.refill_interval_ms = 10000;

    security::RateLimiter limiter(config);
    server::SessionData session;
    limiter.init(session);

    int allowed = 0;
    while (limiter.try_consume(session)) {
        ++allowed;
    }
    REQUIRE(allowed == 10);
}

// ---------------------------------------------------------------------------
// MessageRouter
// ---------------------------------------------------------------------------
TEST_CASE("MessageRouter dispatches to a registered handler", "[router]") {
    protocol::MessageRouter router;

    bool called = false;
    std::string received;
    std::uint16_t received_opcode = 0;

    REQUIRE(router.register_handler(16, [&](server::SessionData &session, std::string_view payload,
                                             server::Socket *) -> bool {
        (void)session;
        called = true;
        received = std::string(payload);
        received_opcode = 16;
        return true;
    }));

    server::SessionData session;
    REQUIRE(router.route(16, session, "payload", nullptr));
    REQUIRE(called);
    REQUIRE(received == "payload");
    REQUIRE(received_opcode == 16);
}

TEST_CASE("MessageRouter returns false for an unknown opcode", "[router]") {
    protocol::MessageRouter router;
    server::SessionData session;

    REQUIRE_FALSE(router.route(42, session, "payload", nullptr));
    REQUIRE_FALSE(router.has_handler(42));
}

TEST_CASE("MessageRouter reports a handler that declines the message", "[router]") {
    protocol::MessageRouter router;

    REQUIRE(router.register_handler(16, [](server::SessionData &, std::string_view,
                                           server::Socket *) -> bool { return false; }));

    server::SessionData session;
    REQUIRE_FALSE(router.route(16, session, "payload", nullptr));
}

TEST_CASE("MessageRouter rejects an out-of-range opcode", "[router]") {
    protocol::MessageRouter router;
    REQUIRE_FALSE(router.register_handler(256, [](server::SessionData &, std::string_view,
                                                  server::Socket *) -> bool { return true; }));
}

TEST_CASE("MessageRouter can unregister a handler", "[router]") {
    protocol::MessageRouter router;
    REQUIRE(router.register_handler(16, [](server::SessionData &, std::string_view,
                                           server::Socket *) -> bool { return true; }));
    REQUIRE(router.has_handler(16));

    router.unregister_handler(16);
    REQUIRE_FALSE(router.has_handler(16));

    server::SessionData session;
    REQUIRE_FALSE(router.route(16, session, "payload", nullptr));
}

// ---------------------------------------------------------------------------
// AuthVerifier
// ---------------------------------------------------------------------------
TEST_CASE("AuthVerifier extracts the token from the header first", "[auth]") {
    const std::string token =
        security::AuthVerifier::extract_token("Bearer header-token", "protocol-token", "query-token");
    REQUIRE(token == "header-token");
}

TEST_CASE("AuthVerifier falls back to the protocol and then the query", "[auth]") {
    REQUIRE(security::AuthVerifier::extract_token("", "protocol-token", "query-token") ==
            "protocol-token");
    REQUIRE(security::AuthVerifier::extract_token("", "", "query-token") == "query-token");
    REQUIRE(security::AuthVerifier::extract_token("", "", "").empty());
}

TEST_CASE("AuthVerifier token extraction is case insensitive", "[auth]") {
    REQUIRE(security::AuthVerifier::extract_token("bearer lower", "", "") == "lower");
    REQUIRE(security::AuthVerifier::extract_token("BEARER upper", "", "") == "upper");
}

TEST_CASE("AuthVerifier accepts a valid HS256 token", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const std::string token = make_hs256_token("topsecret", R"({"sub":"user-1","scope":"read write"})");
    const auto result = verifier.verify_upgrade("Bearer " + token, "", "");

    REQUIRE(result.valid);
    REQUIRE(result.account_id != 0);
    REQUIRE(result.permissions_bitmask == (server::kPermissionRead | server::kPermissionWrite));
}

TEST_CASE("AuthVerifier rejects an expired token", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const std::string token = make_hs256_token("topsecret", R"({"sub":"user-1"})", -3600);
    const auto result = verifier.verify_upgrade("Bearer " + token, "", "");

    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error == "Token expired");
}

TEST_CASE("AuthVerifier rejects an invalid signature", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const std::string token = make_hs256_token("wrong-secret", R"({"sub":"user-1"})");
    const auto result = verifier.verify_upgrade("Bearer " + token, "", "");

    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error == "Invalid signature");
}

TEST_CASE("AuthVerifier rejects a token missing a required claim", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";
    config.required_claims = {"exp", "sub"};

    security::AuthVerifier verifier(config);

    // A token without `exp`.
    const std::string token =
        make_hs256_token("topsecret", R"({"sub":"user-1"})", std::nullopt);
    auto result = verifier.verify_upgrade("Bearer " + token, "", "");
    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error.find("Missing required claim") != std::string::npos);

    // A token without `sub`.
    const std::string no_sub = make_hs256_token("topsecret", R"({"other":"value"})");
    result = verifier.verify_upgrade("Bearer " + no_sub, "", "");
    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error.find("Missing required claim") != std::string::npos);
}

TEST_CASE("AuthVerifier rejects a missing token", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const auto result = verifier.verify_upgrade("", "", "");
    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error == "Missing token");
    REQUIRE(result.status == 401);
}

TEST_CASE("AuthVerifier respects the clock skew tolerance", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";
    config.clock_skew_seconds = 30;

    security::AuthVerifier verifier(config);

    // Expired 10 seconds ago: inside the 30 second skew window.
    const std::string token = make_hs256_token("topsecret", R"({"sub":"user-1"})", -10);
    REQUIRE(verifier.verify_upgrade("Bearer " + token, "", "").valid);
}

TEST_CASE("AuthVerifier rejects a wrong issuer or audience", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";
    config.issuer = "expected-issuer";
    config.audience = "expected-audience";

    security::AuthVerifier verifier(config);

    const std::string wrong_issuer =
        make_hs256_token("topsecret", R"({"sub":"user-1","iss":"other"})");
    REQUIRE_FALSE(verifier.verify_upgrade("Bearer " + wrong_issuer, "", "").valid);

    const std::string wrong_audience =
        make_hs256_token("topsecret", R"({"sub":"user-1","aud":"other"})");
    REQUIRE_FALSE(verifier.verify_upgrade("Bearer " + wrong_audience, "", "").valid);
}

TEST_CASE("AuthVerifier rejects a malformed token", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const auto result = verifier.verify_upgrade("Bearer not-a-jwt", "", "");
    REQUIRE_FALSE(result.valid);
    REQUIRE(result.error == "Malformed token");
}

TEST_CASE("AuthVerifier accepts an HMAC token", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::HmacSha256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    // The HMAC mode expects a token of the form "<payload>.<signature>", where
    // the signature is base64url(HMAC-SHA256(secret, payload)).
    const std::string signature = hmac_sha256_b64("topsecret", "payload");
    const std::string token = "payload." + signature;
    const auto valid = verifier.verify_upgrade("Bearer " + token, "", "");
    REQUIRE(valid.valid);

    // A token whose signature does not match the payload is rejected.
    const auto invalid = verifier.verify_upgrade("Bearer deadbeef.deadbeef", "", "");
    REQUIRE_FALSE(invalid.valid);
    REQUIRE(invalid.error == "Invalid signature");
}

TEST_CASE("AuthVerifier with auth disabled accepts every connection", "[auth]") {
    security::AuthConfig config;
    config.enabled = false;

    security::AuthVerifier verifier(config);

    const auto result = verifier.verify_upgrade("", "", "");
    REQUIRE(result.valid);
}

TEST_CASE("AuthVerifier reads a token from a raw query string", "[auth]") {
    security::AuthConfig config;
    config.mode = security::AuthMode::Hs256;
    config.jwt_secret = "topsecret";

    security::AuthVerifier verifier(config);

    const std::string token = make_hs256_token("topsecret", R"({"sub":"user-1"})");
    const auto result = verifier.verify_upgrade("", "", "token=" + token);
    REQUIRE(result.valid);
}

// ---------------------------------------------------------------------------
// ChannelRegistry
// ---------------------------------------------------------------------------
TEST_CASE("ChannelRegistry tracks subscribers", "[channels]") {
    handlers::ChannelRegistry registry;

    const handlers::ConnectionKey first{0, 1};
    const handlers::ConnectionKey second{1, 2};

    REQUIRE(registry.channel_count() == 0);
    REQUIRE(registry.subscribe("room", first));
    REQUIRE_FALSE(registry.subscribe("room", first));
    REQUIRE(registry.subscribe("room", second));

    REQUIRE(registry.subscriber_count("room") == 2);
    REQUIRE(registry.channel_count() == 1);

    REQUIRE(registry.unsubscribe("room", first));
    REQUIRE_FALSE(registry.unsubscribe("room", first));
    REQUIRE(registry.subscriber_count("room") == 1);

    registry.remove_connection(second);
    REQUIRE(registry.subscriber_count("room") == 0);
}

TEST_CASE("DeliveryRegistry resolves worker hooks", "[delivery]") {
    handlers::DeliveryRegistry registry;

    REQUIRE_FALSE(registry.hook(0));

    bool called = false;
    registry.set_hook(0, [&called](std::uint64_t, std::uint16_t, std::string_view) {
        called = true;
    });

    const auto hook = registry.hook(0);
    REQUIRE(hook);
    hook(1, 16, "payload");
    REQUIRE(called);
}
