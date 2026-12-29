#include "config/ConfigLoader.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <stdexcept>

namespace ws::config {

namespace {

using json = nlohmann::json;

/// Read an optional string field.
std::string get_string(const json &object, const char *key, std::string fallback) {
    if (object.contains(key) && object[key].is_string()) {
        return object[key].get<std::string>();
    }
    return fallback;
}

/// Read an optional unsigned field.
std::uint64_t get_uint(const json &object, const char *key, std::uint64_t fallback) {
    if (object.contains(key) && object[key].is_number_unsigned()) {
        return object[key].get<std::uint64_t>();
    }
    if (object.contains(key) && object[key].is_number_integer()) {
        const auto value = object[key].get<std::int64_t>();
        if (value >= 0) {
            return static_cast<std::uint64_t>(value);
        }
    }
    return fallback;
}

/// Read an optional double field.
double get_double(const json &object, const char *key, double fallback) {
    if (object.contains(key) && object[key].is_number()) {
        return object[key].get<double>();
    }
    return fallback;
}

/// Read an optional boolean field.
bool get_bool(const json &object, const char *key, bool fallback) {
    if (object.contains(key) && object[key].is_boolean()) {
        return object[key].get<bool>();
    }
    return fallback;
}

/// Read an optional string array field.
std::vector<std::string> get_string_array(const json &object, const char *key,
                                          std::vector<std::string> fallback) {
    if (object.contains(key) && object[key].is_array()) {
        std::vector<std::string> values;
        for (const json &entry : object[key]) {
            if (entry.is_string()) {
                values.push_back(entry.get<std::string>());
            }
        }
        return values;
    }
    return fallback;
}

/// Map an auth mode name onto the AuthMode enum.
security::AuthMode auth_mode_from_string(const std::string &name) {
    if (name == "rs256" || name == "jwt_rs256") {
        return security::AuthMode::Rs256;
    }
    if (name == "hs256" || name == "jwt_hs256") {
        return security::AuthMode::Hs256;
    }
    if (name == "hmac" || name == "hmac_sha256") {
        return security::AuthMode::HmacSha256;
    }
    if (name == "none" || name == "disabled") {
        return security::AuthMode::Disabled;
    }
    return security::AuthMode::Hs256;
}

} // namespace

server::ServerConfig load_config(const std::string &path) {
    std::ifstream stream(path);
    if (!stream) {
        throw std::runtime_error("Cannot open config file: " + path);
    }

    json document;
    try {
        stream >> document;
    } catch (const json::parse_error &error) {
        throw std::runtime_error("Invalid JSON in config file " + path + ": " + error.what());
    }

    server::ServerConfig config;

    if (document.contains("server")) {
        const json &server = document["server"];
        config.host = get_string(server, "host", config.host);
        config.port = static_cast<std::uint16_t>(get_uint(server, "port", config.port));
        config.worker_threads = static_cast<std::uint32_t>(
            get_uint(server, "worker_threads", config.worker_threads));
        config.max_payload_bytes =
            static_cast<std::size_t>(get_uint(server, "max_payload_bytes", config.max_payload_bytes));
        config.idle_timeout_ms = get_uint(server, "idle_timeout_ms", config.idle_timeout_ms);
        config.handshake_timeout_ms =
            get_uint(server, "handshake_timeout_ms", config.handshake_timeout_ms);
        config.backpressure_high_water_bytes = static_cast<std::size_t>(
            get_uint(server, "backpressure_high_water_bytes", config.backpressure_high_water_bytes));
        config.backpressure_low_water_bytes = static_cast<std::size_t>(
            get_uint(server, "backpressure_low_water_bytes", config.backpressure_low_water_bytes));
        config.shutdown_timeout_ms =
            get_uint(server, "shutdown_timeout_ms", config.shutdown_timeout_ms);
    }

    if (document.contains("tls")) {
        const json &tls = document["tls"];
        config.tls_enabled = get_bool(tls, "enabled", config.tls_enabled);
        config.tls_cert_file = get_string(tls, "cert_file", config.tls_cert_file);
        config.tls_key_file = get_string(tls, "key_file", config.tls_key_file);
        config.tls_min_version = get_string(tls, "min_version", config.tls_min_version);
        config.tls_cipher_suites = get_string_array(tls, "cipher_suites", config.tls_cipher_suites);
        config.tls_alpn_protocols = get_string_array(tls, "alpn_protocols", config.tls_alpn_protocols);

        if (tls.contains("sni_map") && tls["sni_map"].is_object()) {
            for (const auto &entry : tls["sni_map"].items()) {
                if (!entry.value().is_object()) {
                    continue;
                }
                const std::string cert = get_string(entry.value(), "cert_file", "");
                const std::string key = get_string(entry.value(), "key_file", "");
                if (!cert.empty() && !key.empty()) {
                    config.tls_sni_map.emplace(entry.key(), std::make_pair(cert, key));
                }
            }
        }
    }

    if (document.contains("auth")) {
        const json &auth = document["auth"];
        config.auth.enabled = get_bool(auth, "enabled", config.auth.enabled);
        config.auth.mode = auth_mode_from_string(get_string(auth, "mode", "hs256"));
        config.auth.jwt_secret = get_string(auth, "jwt_secret", config.auth.jwt_secret);
        config.auth.jwks_url = get_string(auth, "jwks_url", config.auth.jwks_url);
        config.auth.jwks_cache_ttl_seconds =
            static_cast<std::int64_t>(get_uint(auth, "jwks_cache_ttl_seconds",
                                              static_cast<std::uint64_t>(
                                                  config.auth.jwks_cache_ttl_seconds)));
        config.auth.issuer = get_string(auth, "issuer", config.auth.issuer);
        config.auth.audience = get_string(auth, "audience", config.auth.audience);
        config.auth.clock_skew_seconds = static_cast<std::int64_t>(
            get_uint(auth, "clock_skew_seconds", static_cast<std::uint64_t>(config.auth.clock_skew_seconds)));
        config.auth.hash_account_ids = get_bool(auth, "hash_account_ids", config.auth.hash_account_ids);
        config.auth.required_claims =
            get_string_array(auth, "required_claims", config.auth.required_claims);
    }

    if (document.contains("rate_limit")) {
        const json &rate = document["rate_limit"];
        config.rate_limit.tokens_per_second =
            get_double(rate, "tokens_per_second", config.rate_limit.tokens_per_second);
        config.rate_limit.burst_capacity =
            get_double(rate, "burst_capacity", config.rate_limit.burst_capacity);
        config.rate_limit.refill_interval_ms = static_cast<std::int64_t>(
            get_uint(rate, "refill_interval_ms",
                     static_cast<std::uint64_t>(config.rate_limit.refill_interval_ms)));
    }

    if (document.contains("logging")) {
        const json &logging = document["logging"];
        config.log_level = get_string(logging, "level", config.log_level);
        config.log_pattern = get_string(logging, "pattern", config.log_pattern);
        config.log_file = get_string(logging, "file", config.log_file);
    }

    return config;
}

} // namespace ws::config
