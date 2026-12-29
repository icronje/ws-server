// JwksClient - Fetches and caches a JSON Web Key Set (JWKS).
//
// The server verifies RS256 tokens against the public keys published by a
// JWKS endpoint. The keys are fetched over HTTP(S) and cached until the
// configured TTL expires.
//
// The transport is implemented with OpenSSL's BIO API, which is already a
// project dependency, so no additional HTTP client library is required.

#ifndef WS_SERVER_SECURITY_JWKS_CLIENT_HPP
#define WS_SERVER_SECURITY_JWKS_CLIENT_HPP

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>

namespace ws::security {

/// A single RSA public key from a JWKS document.
struct JwksKey {
    /// Key id, as published in the JWKS ("kid").
    std::string kid;

    /// The public key in PEM (SubjectPublicKeyInfo) form.
    std::string public_key_pem;
};

/// Fetches the raw body of a URL. Returns false when the request failed.
///
/// Exposed so tests can inject a mock JWKS endpoint without a network.
using JwksFetcher = std::function<bool(std::string_view url, std::string &body)>;

/// Fetch a URL over HTTP or HTTPS and return the response body.
///
/// Uses OpenSSL's BIO API, so HTTPS is supported without an extra dependency.
/// Returns false on any transport, TLS or protocol error.
bool http_get(std::string_view url, std::string &body);

/// Fetches a JWKS document and caches the RSA keys it contains.
///
/// Keys are cached per key id until `ttl_seconds` elapses. A refresh happens
/// when the cache is empty, when the cache is stale, or when a requested key
/// id is not present in the cache.
class JwksCache {
public:
    /// Build a cache that fetches through `fetcher`.
    ///
    /// When no fetcher is given, the default transport is used (OpenSSL BIO).
    ///
    /// `ttl_seconds` controls how long fetched keys stay valid. A TTL of zero
    /// or less disables caching, so every lookup refetches.
    JwksCache(std::string url, std::int64_t ttl_seconds = 300,
              JwksFetcher fetcher = nullptr);

    /// Look up a key by id, refreshing the cache when needed.
    ///
    /// Returns false when the key is not available and could not be fetched.
    bool get_key(std::string_view kid, JwksKey &out);

    /// Number of cached keys (for tests and diagnostics).
    std::size_t key_count() const;

    /// Drop every cached key.
    void clear();

    /// True when the cached keys are older than the TTL.
    bool is_stale() const;

private:
    /// Fetch the JWKS document and replace the cache with its keys.
    bool refresh_locked();

    std::string url_;
    std::int64_t ttl_seconds_ = 300;
    JwksFetcher fetcher_;
    mutable std::mutex mutex_;
    std::map<std::string, JwksKey> keys_;
    std::chrono::steady_clock::time_point fetched_at_{};
    bool ever_fetched_ = false;
};

} // namespace ws::security

#endif // WS_SERVER_SECURITY_JWKS_CLIENT_HPP
