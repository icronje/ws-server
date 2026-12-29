#include "JwksClient.hpp"

#include <nlohmann/json.hpp>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <vector>

namespace ws::security {

namespace {

using json = nlohmann::json;

/// Largest JWKS document accepted, in bytes. A JWKS is a small document, so a
/// generous limit still protects against a hostile or broken endpoint.
constexpr std::size_t kMaxJwksBytes = 1024 * 1024;

/// Split a URL into its parts.
///
/// Returns false when the URL is not usable (missing scheme or host).
bool split_url(std::string_view url,
               std::string &scheme,
               std::string &host,
               std::string &port,
               std::string &path) {
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return false;
    }
    scheme = std::string(url.substr(0, scheme_end));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (scheme != "http" && scheme != "https") {
        return false;
    }

    const std::string_view rest = url.substr(scheme_end + 3);
    const std::size_t slash = rest.find('/');
    std::string_view authority = rest;
    if (slash != std::string_view::npos) {
        authority = rest.substr(0, slash);
        path = std::string(rest.substr(slash));
    }
    if (path.empty()) {
        path = "/";
    }

    // Strip any userinfo component; it is not supported.
    const std::size_t at = authority.rfind('@');
    if (at != std::string_view::npos) {
        authority = authority.substr(at + 1);
    }

    // Split off an explicit port.
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(']') == std::string_view::npos) {
        port = std::string(authority.substr(colon + 1));
        authority = authority.substr(0, colon);
    } else {
        port = (scheme == "https") ? "443" : "80";
    }

    host = std::string(authority);
    return !host.empty() && !port.empty();
}

/// Decode a base64url segment (padding optional), as used by the JWK members.
std::vector<unsigned char> base64url_decode(std::string_view input) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::vector<unsigned char> out;
    out.reserve((input.size() * 3) / 4 + 3);

    std::uint32_t accumulator = 0;
    int bits = 0;
    for (const char c : input) {
        if (c == '=') {
            break;
        }
        const auto position = kAlphabet.find(c);
        if (position == std::string_view::npos) {
            return {};
        }
        accumulator = (accumulator << 6) | static_cast<std::uint32_t>(position);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((accumulator >> bits) & 0xFFu));
        }
    }
    return out;
}

/// Convert a JWK modulus/exponent pair into a PEM public key.
///
/// The modulus is the big-endian big integer of the RSA modulus, and the
/// exponent is the big-endian big integer of the public exponent.
///
/// The key is built with the provider-based EVP_PKEY_fromdata() API rather
/// than the deprecated low-level RSA_* functions.
bool rsa_jwk_to_pem(const std::vector<unsigned char> &modulus,
                    const std::vector<unsigned char> &exponent,
                    std::string &pem_out) {
    if (modulus.empty() || exponent.empty()) {
        return false;
    }

    BIGNUM *n = BN_bin2bn(modulus.data(), static_cast<int>(modulus.size()), nullptr);
    BIGNUM *e = BN_bin2bn(exponent.data(), static_cast<int>(exponent.size()), nullptr);
    if (n == nullptr || e == nullptr) {
        BN_free(n);
        BN_free(e);
        return false;
    }

    // The OSSL_PARAM_BLD takes ownership of the BIGNUMs.
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    if (builder == nullptr) {
        BN_free(n);
        BN_free(e);
        return false;
    }

    bool ok = false;
    if (OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(builder);
        if (params != nullptr) {
            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
            if (ctx != nullptr) {
                EVP_PKEY *pkey = nullptr;
                if (EVP_PKEY_fromdata_init(ctx) == 1 &&
                    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
                    BIO *bio = BIO_new(BIO_s_mem());
                    if (bio != nullptr) {
                        if (PEM_write_bio_PUBKEY(bio, pkey) == 1) {
                            char *data = nullptr;
                            const long length = BIO_get_mem_data(bio, &data);
                            if (length > 0 && data != nullptr) {
                                pem_out.assign(data, static_cast<std::size_t>(length));
                                ok = true;
                            }
                        }
                        BIO_free(bio);
                    }
                    EVP_PKEY_free(pkey);
                }
                EVP_PKEY_CTX_free(ctx);
            }
            OSSL_PARAM_free(params);
        }
    }

    // The builder owns the BIGNUMs once they were pushed into it.
    OSSL_PARAM_BLD_free(builder);
    return ok;
}

/// Parse a JWKS document into the RSA public keys it publishes.
bool parse_jwks(std::string_view body, std::map<std::string, JwksKey> &keys_out) {
    json document;
    try {
        document = json::parse(body);
    } catch (const json::parse_error &) {
        return false;
    }
    if (!document.is_object() || !document.contains("keys") || !document["keys"].is_array()) {
        return false;
    }

    for (const json &entry : document["keys"]) {
        if (!entry.is_object()) {
            continue;
        }
        // Only RSA keys are supported by the RS256 verifier.
        if (!entry.contains("kty") || !entry["kty"].is_string() ||
            entry["kty"].get<std::string>() != "RSA") {
            continue;
        }
        if (!entry.contains("n") || !entry["n"].is_string()) {
            continue;
        }
        if (!entry.contains("e") || !entry["e"].is_string()) {
            continue;
        }

        std::string kid;
        if (entry.contains("kid") && entry["kid"].is_string()) {
            kid = entry["kid"].get<std::string>();
        }

        const auto modulus = base64url_decode(entry["n"].get<std::string>());
        const auto exponent = base64url_decode(entry["e"].get<std::string>());

        std::string pem;
        if (!rsa_jwk_to_pem(modulus, exponent, pem)) {
            continue;
        }

        JwksKey key;
        key.kid = kid;
        key.public_key_pem = std::move(pem);
        keys_out[kid] = std::move(key);
    }
    return true;
}

/// Read the full response body from a BIO, up to `limit` bytes.
bool read_bio_body(BIO *bio, std::string &body, std::size_t limit) {
    char buffer[4096];
    while (true) {
        const int read = BIO_read(bio, buffer, static_cast<int>(sizeof(buffer)));
        if (read < 0) {
            return false;
        }
        if (read == 0) {
            break;
        }
        if (body.size() + static_cast<std::size_t>(read) > limit) {
            return false;
        }
        body.append(buffer, static_cast<std::size_t>(read));
    }
    return true;
}

} // namespace

bool http_get(std::string_view url, std::string &body) {
    body.clear();

    std::string scheme;
    std::string host;
    std::string port;
    std::string path;
    if (!split_url(url, scheme, host, port, path)) {
        return false;
    }

    const bool secure = (scheme == "https");

    // Owns the SSL_CTX for the duration of the request. It must outlive the
    // BIO, so it is released only after the BIO has been freed.
    SSL_CTX *ctx = nullptr;
    BIO *bio = nullptr;
    if (secure) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx == nullptr) {
            return false;
        }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

        // BIO_new_ssl_connect() creates a BIO chain that connects and then
        // negotiates TLS. The SSL object is attached to it so the hostname can
        // be checked against the peer certificate.
        bio = BIO_new_ssl_connect(ctx);
        if (bio == nullptr) {
            SSL_CTX_free(ctx);
            return false;
        }

        SSL *ssl = SSL_new(ctx);
        if (ssl == nullptr) {
            BIO_free_all(bio);
            SSL_CTX_free(ctx);
            return false;
        }
        // The BIO owns the SSL object from here on.
        BIO_set_ssl(bio, ssl, BIO_NOCLOSE);

        BIO_set_conn_hostname(bio, host.c_str());
        BIO_set_conn_port(bio, port.c_str());

        // Verify the hostname against the certificate.
        SSL_set_tlsext_host_name(ssl, host.c_str());
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        X509_VERIFY_PARAM_set1_host(param, host.c_str(), 0);
    } else {
        bio = BIO_new_connect((host + ":" + port).c_str());
        if (bio == nullptr) {
            return false;
        }
    }

    const std::string request = "GET " + path +
                                " HTTP/1.1\r\n"
                                "Host: " + host +
                                "\r\n"
                                "User-Agent: ws-server\r\n"
                                "Accept: application/json\r\n"
                                "Connection: close\r\n"
                                "\r\n";

    bool ok = false;
    if (BIO_write(bio, request.data(), static_cast<int>(request.size())) > 0) {
        // Read the whole response, then split off the status line and headers.
        std::string raw;
        if (read_bio_body(bio, raw, kMaxJwksBytes)) {
            const std::size_t header_end = raw.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                const std::string_view headers(raw.data(), header_end);
                // The status line is "HTTP/1.1 200 OK".
                const std::size_t space = headers.find(' ');
                if (space != std::string_view::npos) {
                    const std::string_view code(headers.data() + space + 1, 3);
                    if (code == "200") {
                        body = raw.substr(header_end + 4);
                        ok = true;
                    }
                }
            }
        }
    }

    BIO_free_all(bio);
    SSL_CTX_free(ctx);
    return ok;
}

JwksCache::JwksCache(std::string url, std::int64_t ttl_seconds, JwksFetcher fetcher)
    : url_(std::move(url)), ttl_seconds_(ttl_seconds),
      fetcher_(fetcher ? std::move(fetcher) : JwksFetcher(&http_get)) {}

bool JwksCache::refresh_locked() {
    std::string body;
    if (!fetcher_(url_, body)) {
        return false;
    }
    std::map<std::string, JwksKey> parsed;
    if (!parse_jwks(body, parsed)) {
        return false;
    }
    keys_ = std::move(parsed);
    fetched_at_ = std::chrono::steady_clock::now();
    ever_fetched_ = true;
    return true;
}

bool JwksCache::get_key(std::string_view kid, JwksKey &out) {
    std::lock_guard<std::mutex> lock(mutex_);

    const bool stale = !ever_fetched_ || is_stale();
    const bool kid_missing = keys_.find(std::string(kid)) == keys_.end();

    // Refresh when the cache is empty or expired, or when the requested key
    // is not in it (the endpoint may have rotated its keys).
    if (stale || kid_missing) {
        if (!refresh_locked()) {
            // A failed refresh must not drop the keys we already have: a
            // transient endpoint failure should not invalidate live tokens.
            // The cached key is served instead, even when the cache is stale.
            const auto cached = keys_.find(std::string(kid));
            if (cached != keys_.end()) {
                out = cached->second;
                return true;
            }
            return false;
        }
    }

    const auto it = keys_.find(std::string(kid));
    if (it == keys_.end()) {
        return false;
    }
    out = it->second;
    return true;
}

std::size_t JwksCache::key_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return keys_.size();
}

void JwksCache::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    keys_.clear();
    ever_fetched_ = false;
    fetched_at_ = {};
}

bool JwksCache::is_stale() const {
    if (!ever_fetched_) {
        return true;
    }
    if (ttl_seconds_ <= 0) {
        return true;
    }
    const auto age = std::chrono::steady_clock::now() - fetched_at_;
    return age >= std::chrono::seconds(ttl_seconds_);
}

} // namespace ws::security
