#include "AuthVerifier.hpp"

#include <nlohmann/json.hpp>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>

namespace ws::security {

namespace {

using json = nlohmann::json;

/// Decode a base64url segment (padding optional).
std::vector<unsigned char> base64url_decode(std::string_view input) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::vector<unsigned char> out;
    out.reserve((input.size() * 3) / 4 + 3);

    std::uint32_t accumulator = 0;
    int bits = 0;

    for (const char c : input) {
        const auto pos = kAlphabet.find(c);
        if (pos == std::string_view::npos) {
            // Skip '=' padding and any other unexpected character.
            continue;
        }
        accumulator = (accumulator << 6) | static_cast<std::uint32_t>(pos);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((accumulator >> bits) & 0xFFU));
        }
    }
    return out;
}

/// Percent-decode a query parameter value in place.
std::string percent_decode(std::string_view input) {
    std::string out;
    out.reserve(input.size());

    auto hex_value = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };

    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            const int hi = hex_value(input[i + 1]);
            const int lo = hex_value(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        if (input[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(input[i]);
    }
    return out;
}

/// Extract the `token` query parameter from a raw query string.
std::string extract_query_token(std::string_view query) {
    std::size_t start = 0;
    while (start <= query.size()) {
        const std::size_t end = query.find('&', start);
        const std::size_t stop = (end == std::string_view::npos) ? query.size() : end;

        const std::string_view pair = query.substr(start, stop - start);
        const std::size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == "token") {
            return percent_decode(pair.substr(eq + 1));
        }

        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return {};
}

/// FNV-1a 64-bit hash used to turn an account id into an opaque number.
std::uint64_t hash_account_id(std::string_view account_id) noexcept {
    std::uint64_t hash = 14695981039346656037ULL;
    for (const char c : account_id) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(c));
        hash *= 1099511628211ULL;
    }
    return hash;
}

/// Map a `scope` string to permission bits.
std::uint64_t permissions_from_scope(std::string_view scope) noexcept {
    std::uint64_t bits = 0;
    std::size_t start = 0;
    while (start <= scope.size()) {
        const std::size_t end = scope.find(' ', start);
        const std::size_t stop = (end == std::string_view::npos) ? scope.size() : end;
        const std::string_view item = scope.substr(start, stop - start);

        if (item == "read" || item == "subscribe") {
            bits |= server::kPermissionRead;
        } else if (item == "write" || item == "publish") {
            bits |= server::kPermissionWrite;
        } else if (item == "admin") {
            bits |= server::kPermissionRead | server::kPermissionWrite;
        }

        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return bits;
}

/// Parse a JSON Web Token into its decoded header and claims.
///
/// Returns false when the token is not a well-formed JWT.
bool decode_jwt(std::string_view token, json &header, json &claims) {
    const std::size_t first_dot = token.find('.');
    if (first_dot == std::string_view::npos) {
        return false;
    }
    const std::size_t second_dot = token.find('.', first_dot + 1);
    if (second_dot == std::string_view::npos) {
        return false;
    }

    const auto header_bytes = base64url_decode(token.substr(0, first_dot));
    const auto claims_bytes = base64url_decode(token.substr(first_dot + 1, second_dot - first_dot - 1));

    if (header_bytes.empty() || claims_bytes.empty()) {
        return false;
    }

    try {
        header = json::parse(header_bytes.begin(), header_bytes.end());
        claims = json::parse(claims_bytes.begin(), claims_bytes.end());
    } catch (const json::parse_error &) {
        return false;
    }
    return true;
}

/// Verify an HS256 signature with the shared secret.
bool verify_hs256(std::string_view signing_input,
                  std::string_view signature,
                  std::string_view secret) {
    // Non-const: OpenSSL's HMAC() writes the digest into this buffer.
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;

    const unsigned char *result = HMAC(EVP_sha256(),
                                       secret.data(),
                                       static_cast<int>(secret.size()),
                                       reinterpret_cast<const unsigned char *>(signing_input.data()),
                                       signing_input.size(),
                                       digest.data(),
                                       &digest_len);
    // EVP_MAX_MD_SIZE is the largest digest any algorithm can produce; a
    // SHA-256 digest is always exactly 32 bytes. Compare against the real
    // digest size, not the buffer capacity.
    constexpr std::size_t kSha256DigestLen = 32;
    if (result == nullptr || digest_len != kSha256DigestLen) {
        return false;
    }

    const auto sig = base64url_decode(signature);
    if (sig.size() != digest_len) {
        return false;
    }
    return CRYPTO_memcmp(sig.data(), digest.data(), digest_len) == 0;
}

/// Verify an RS256 signature with an RSA public key in PEM form.
///
/// The signing input is the JWT header and claims joined by a dot, exactly as
/// it appears in the token, and the signature is checked with RSA-PKCS1-v1_5
/// over SHA-256.
bool verify_rs256(std::string_view signing_input,
                  std::string_view signature,
                  const std::string &public_key_pem) {
    const auto signature_bytes = base64url_decode(signature);
    if (signature_bytes.empty()) {
        return false;
    }

    BIO *bio = BIO_new_mem_buf(public_key_pem.data(),
                               static_cast<int>(public_key_pem.size()));
    if (bio == nullptr) {
        return false;
    }
    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (pkey == nullptr) {
        return false;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        EVP_PKEY_free(pkey);
        return false;
    }

    bool ok = false;
    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1) {
        ok = EVP_DigestVerify(ctx,
                              signature_bytes.data(),
                              signature_bytes.size(),
                              reinterpret_cast<const unsigned char *>(signing_input.data()),
                              signing_input.size()) == 1;
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

/// Verify an HMAC-SHA256 token of the form "<payload>.<signature>".
///
/// The signature is `base64url(HMAC-SHA256(secret, payload))`, so the payload
/// travels with the token and the digest can be recomputed over it.
bool verify_hmac_sha256(std::string_view token, std::string_view secret) {
    const std::size_t dot = token.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 == token.size()) {
        return false;
    }
    const std::string_view payload = token.substr(0, dot);
    const std::string_view signature = token.substr(dot + 1);

    // Non-const: OpenSSL's HMAC() writes the digest into this buffer.
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;

    const unsigned char *result = HMAC(EVP_sha256(),
                                       secret.data(),
                                       static_cast<int>(secret.size()),
                                       reinterpret_cast<const unsigned char *>(payload.data()),
                                       payload.size(),
                                       digest.data(),
                                       &digest_len);
    // EVP_MAX_MD_SIZE is the largest digest any algorithm can produce; a
    // SHA-256 digest is always exactly 32 bytes. Compare against the real
    // digest size, not the buffer capacity.
    constexpr std::size_t kSha256DigestLen = 32;
    if (result == nullptr || digest_len != kSha256DigestLen) {
        return false;
    }

    const auto sig = base64url_decode(signature);
    if (sig.size() != digest_len) {
        return false;
    }
    return CRYPTO_memcmp(sig.data(), digest.data(), digest_len) == 0;
}

} // namespace

std::string AuthVerifier::extract_token(std::string_view auth_header,
                                        std::string_view ws_protocol,
                                        std::string_view query_token) {
    // 1. Authorization: Bearer <token>
    if (!auth_header.empty()) {
        constexpr std::string_view kBearer = "bearer ";
        std::string_view header = auth_header;
        while (!header.empty() && std::isspace(static_cast<unsigned char>(header.front()))) {
            header.remove_prefix(1);
        }
        if (header.size() > kBearer.size()) {
            // The scheme is case-insensitive per RFC 7235, so compare the
            // header prefix in lower case against the "bearer " keyword.
            std::string lowered = std::string(header.substr(0, kBearer.size()));
            std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lowered == kBearer) {
                std::string_view token = header.substr(kBearer.size());
                while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back()))) {
                    token.remove_suffix(1);
                }
                if (!token.empty()) {
                    return std::string(token);
                }
            }
        }
    }

    // 2. Sec-WebSocket-Protocol: <token>
    if (!ws_protocol.empty()) {
        std::string_view protocol = ws_protocol;
        while (!protocol.empty() && std::isspace(static_cast<unsigned char>(protocol.front()))) {
            protocol.remove_prefix(1);
        }
        while (!protocol.empty() && std::isspace(static_cast<unsigned char>(protocol.back()))) {
            protocol.remove_suffix(1);
        }
        if (!protocol.empty()) {
            return std::string(protocol);
        }
    }

    // 3. ?token=<token>. The caller may pass either the bare token or the
    //    raw query string; both are handled here.
    if (!query_token.empty()) {
        if (query_token.find('=') != std::string_view::npos) {
            const std::string from_query = extract_query_token(query_token);
            if (!from_query.empty()) {
                return from_query;
            }
        }
        return std::string(query_token);
    }

    return {};
}

std::size_t AuthVerifier::cached_key_count() const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    return jwks_cache_ ? jwks_cache_->key_count() : 0;
}

void AuthVerifier::clear_key_cache() {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (jwks_cache_) {
        jwks_cache_->clear();
    }
}

void AuthVerifier::set_jwks_fetcher(JwksFetcher fetcher) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    // The cache holds a reference to the fetcher, so it is rebuilt with the
    // new one. The cached keys are dropped, so the next lookup refetches.
    jwks_cache_.reset();
    jwks_fetcher_ = std::move(fetcher);
}

JwksCache &AuthVerifier::jwks_cache() const {
    // The cache is created on first use, so a verifier that never verifies an
    // RS256 token never touches the network.
    if (!jwks_cache_) {
        jwks_cache_ = std::make_unique<JwksCache>(config_.jwks_url,
                                                  config_.jwks_cache_ttl_seconds,
                                                  jwks_fetcher_);
    }
    return *jwks_cache_;
}

bool AuthVerifier::jwks_key(std::string_view kid, JwksKey &out) const {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    return jwks_cache().get_key(kid, out);
}

AuthResult AuthVerifier::verify_upgrade(std::string_view auth_header,
                                        std::string_view ws_protocol,
                                        std::string_view query_token) const {
    AuthResult result;

    if (!config_.enabled) {
        result.valid = true;
        result.account_id = 0;
        result.permissions_bitmask = server::kPermissionRead | server::kPermissionWrite;
        return result;
    }

    const std::string token = extract_token(auth_header, ws_protocol, query_token);
    if (token.empty()) {
        result.error = "Missing token";
        result.status = 401;
        return result;
    }

    if (config_.mode == AuthMode::HmacSha256) {
        if (!verify_hmac_sha256(token, config_.jwt_secret)) {
            result.error = "Invalid signature";
            result.status = 401;
            return result;
        }
        result.valid = true;
        // The account id is derived from the signed payload, not from the
        // signature, so it stays stable across re-signings of the same
        // payload.
        const std::size_t dot = token.rfind('.');
        result.account_id = hash_account_id(token.substr(0, dot));
        result.permissions_bitmask = server::kPermissionRead | server::kPermissionWrite;
        return result;
    }

    json header;
    json claims;
    if (!decode_jwt(token, header, claims)) {
        result.error = "Malformed token";
        result.status = 401;
        return result;
    }

    // Required claims.
    for (const std::string &claim : config_.required_claims) {
        if (!claims.contains(claim)) {
            result.error = "Missing required claim: " + claim;
            result.status = 401;
            return result;
        }
    }

    // Expiry, with clock-skew tolerance.
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    if (claims.contains("exp")) {
        const auto exp = claims["exp"].get<std::int64_t>();
        if (now - config_.clock_skew_seconds > exp) {
            result.error = "Token expired";
            result.status = 401;
            return result;
        }
    }

    // Not-before.
    if (claims.contains("nbf")) {
        const auto nbf = claims["nbf"].get<std::int64_t>();
        if (now + config_.clock_skew_seconds < nbf) {
            result.error = "Token not yet valid";
            result.status = 401;
            return result;
        }
    }

    // Issuer and audience.
    if (!config_.issuer.empty() && claims.contains("iss")) {
        if (claims["iss"].get<std::string>() != config_.issuer) {
            result.error = "Invalid issuer";
            result.status = 401;
            return result;
        }
    }
    if (!config_.audience.empty() && claims.contains("aud")) {
        const json &aud = claims["aud"];
        bool matched = false;
        if (aud.is_string()) {
            matched = aud.get<std::string>() == config_.audience;
        } else if (aud.is_array()) {
            for (const json &entry : aud) {
                if (entry.is_string() && entry.get<std::string>() == config_.audience) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            result.error = "Invalid audience";
            result.status = 401;
            return result;
        }
    }

    // Signature.
    //
    // `token` is a std::string, and std::string::substr returns a new
    // std::string *by value*. Binding that temporary to a std::string_view
    // would leave the view dangling once the temporary is destroyed. Build the
    // views over the stable `token` buffer instead.
    const std::string_view token_view(token);
    const std::size_t first_dot = token_view.find('.');
    const std::size_t second_dot = token_view.find('.', first_dot + 1);
    const std::string_view signing_input = token_view.substr(0, second_dot);
    const std::string_view signature = token_view.substr(second_dot + 1);

    if (config_.mode == AuthMode::Hs256) {
        if (!verify_hs256(signing_input, signature, config_.jwt_secret)) {
            result.error = "Invalid signature";
            result.status = 401;
            return result;
        }
    } else if (config_.mode == AuthMode::Rs256) {
        // The signing key is selected by the "kid" header of the JWT.
        std::string kid;
        if (header.contains("kid") && header["kid"].is_string()) {
            kid = header["kid"].get<std::string>();
        }

        JwksKey key;
        if (!jwks_key(kid, key)) {
            result.error = "No signing keys available";
            result.status = 401;
            return result;
        }

        if (!verify_rs256(signing_input, signature, key.public_key_pem)) {
            result.error = "Invalid signature";
            result.status = 401;
            return result;
        }
    }

    // Account id.
    if (claims.contains("sub")) {
        const std::string sub = claims["sub"].is_string()
                                    ? claims["sub"].get<std::string>()
                                    : claims["sub"].dump();
        result.account_id = config_.hash_account_ids ? hash_account_id(sub)
                                                     : hash_account_id(sub);
    }

    // Permissions.
    if (claims.contains("permissions")) {
        const json &permissions = claims["permissions"];
        if (permissions.is_number_unsigned()) {
            result.permissions_bitmask = permissions.get<std::uint64_t>();
        } else if (permissions.is_array()) {
            for (const json &entry : permissions) {
                if (entry.is_string()) {
                    result.permissions_bitmask |= permissions_from_scope(entry.get<std::string>());
                }
            }
        }
    } else if (claims.contains("scope")) {
        result.permissions_bitmask = permissions_from_scope(claims["scope"].get<std::string>());
    } else {
        result.permissions_bitmask = server::kPermissionRead | server::kPermissionWrite;
    }

    result.valid = true;
    return result;
}

} // namespace ws::security
