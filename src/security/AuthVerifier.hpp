// AuthVerifier - Authentication during the HTTP upgrade handshake.
//
// Verifies bearer tokens presented on the WebSocket upgrade request. Tokens
// may be a JWT (RS256 via a JWKS endpoint, or HS256 via a shared secret) or
// a plain HMAC-SHA256 signature.
//
// Token sources, in priority order:
//   1. `Authorization: Bearer <token>`
//   2. `Sec-WebSocket-Protocol: <token>`
//   3. `?token=<token>` query parameter

#ifndef WS_SERVER_SECURITY_AUTH_VERIFIER_HPP
#define WS_SERVER_SECURITY_AUTH_VERIFIER_HPP

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "security/JwksClient.hpp"
#include "server/SessionData.hpp"

namespace ws::security {

/// Signature algorithm used to verify a token.
enum class AuthMode {
    Disabled,
    Hs256,
    Rs256,
    HmacSha256,
};

/// Authentication configuration.
struct AuthConfig {
    bool enabled = true;
    AuthMode mode = AuthMode::Hs256;

    /// Shared secret for HS256 / HMAC-SHA256 verification.
    std::string jwt_secret;

    /// JWKS endpoint used for RS256 verification.
    std::string jwks_url;

    /// How long a fetched JWKS stays valid, in seconds.
    std::int64_t jwks_cache_ttl_seconds = 300;

    /// Claims that must be present in a JWT.
    std::vector<std::string> required_claims{"exp", "sub"};

    /// Expected `iss` claim (empty = not checked).
    std::string issuer;

    /// Expected `aud` claim (empty = not checked).
    std::string audience;

    /// Tolerated clock skew, in seconds.
    std::int64_t clock_skew_seconds = 30;

    /// Hash account ids so raw identifiers are never stored.
    bool hash_account_ids = true;
};

/// Result of an upgrade authentication attempt.
struct AuthResult {
    /// True when the token was accepted.
    bool valid = false;

    /// Authenticated account id (hashed when configured).
    std::uint64_t account_id = 0;

    /// Permission bits granted to the account.
    std::uint64_t permissions_bitmask = 0;

    /// Reason the token was rejected (empty when valid).
    std::string error;

    /// HTTP status to answer the upgrade with (401 for auth failures).
    int status = 401;

    /// True when the token was accepted.
    explicit operator bool() const noexcept { return valid; }
};

class AuthVerifier {
public:
    explicit AuthVerifier(AuthConfig config = {}) : config_(std::move(config)) {}

    /// Verify an upgrade request.
    ///
    /// The three token sources are tried in priority order; the first one that
    /// yields a non-empty token is used.
    AuthResult verify_upgrade(std::string_view auth_header,
                              std::string_view ws_protocol,
                              std::string_view query_token) const;

    /// Extract the token from the three sources, honouring the priority order.
    ///
    /// Exposed for unit testing.
    static std::string extract_token(std::string_view auth_header,
                                     std::string_view ws_protocol,
                                     std::string_view query_token);

    /// The configuration in use.
    const AuthConfig &config() const noexcept { return config_; }

    /// Number of cached JWKS keys (for tests and diagnostics).
    std::size_t cached_key_count() const;

    /// Drop every cached JWKS key.
    void clear_key_cache();

    /// Replace the function used to fetch the JWKS document.
    ///
    /// Exposed for tests, which use it to serve a mock JWKS endpoint without
    /// a network. The cache is dropped, so the next lookup refetches.
    void set_jwks_fetcher(JwksFetcher fetcher);

private:
    /// The JWKS cache, created on first use.
    ///
    /// Requires the cache mutex to be held by the caller.
    JwksCache &jwks_cache() const;

    /// Look up a JWKS key by id, refreshing the cache when needed.
    bool jwks_key(std::string_view kid, JwksKey &out) const;

    AuthConfig config_;

    /// Cache of JWKS public keys, keyed by key id.
    ///
    /// The cache is created lazily so a verifier that never uses RS256 never
    /// touches the network.
    mutable std::mutex cache_mutex_;
    mutable std::unique_ptr<JwksCache> jwks_cache_;

    /// Function used to fetch the JWKS document.
    ///
    /// Empty means the default transport (OpenSSL BIO) is used. Tests replace
    /// it to serve a mock JWKS endpoint.
    mutable JwksFetcher jwks_fetcher_;
};

} // namespace ws::security

#endif // WS_SERVER_SECURITY_AUTH_VERIFIER_HPP
