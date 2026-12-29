// RateLimiter - O(1) token bucket rate limiter.
//
// The bucket state lives inline in SessionData, so the limiter performs no
// allocation and takes no lock: each connection is owned by exactly one
// worker thread and is only touched from that thread.
//
// The hot path is designed to branch-predict well: the common case is
// "enough tokens", which returns true after a single comparison.

#ifndef WS_SERVER_SECURITY_RATE_LIMITER_HPP
#define WS_SERVER_SECURITY_RATE_LIMITER_HPP

#include <cstdint>

#include "server/SessionData.hpp"

namespace ws::security {

/// Rate limiter configuration.
struct RateLimitConfig {
    /// Tokens granted per second.
    double tokens_per_second = 100.0;

    /// Maximum number of tokens the bucket can hold (burst size).
    double burst_capacity = 200.0;

    /// Minimum interval between two refill computations, in milliseconds.
    /// Refills are skipped entirely until this interval has elapsed.
    std::int64_t refill_interval_ms = 10;
};

/// Per-connection token bucket.
class RateLimiter {
public:
    explicit RateLimiter(RateLimitConfig config = {}) : config_(config) {}

    /// Fill the bucket to burst capacity and reset the refill clock.
    void init(server::SessionData &state) const noexcept;

    /// Try to consume one token.
    ///
    /// Returns true when the token was consumed (the message may proceed) and
    /// false when the bucket is empty (the caller must rate-limit the peer).
    bool try_consume(server::SessionData &state) const noexcept;

    /// Refill the bucket to burst capacity (e.g. after re-authentication).
    void reset(server::SessionData &state) const noexcept;

    /// The configuration in use.
    const RateLimitConfig &config() const noexcept { return config_; }

    /// Replace the configuration.
    void set_config(const RateLimitConfig &config) noexcept { config_ = config; }

private:
    RateLimitConfig config_;
};

} // namespace ws::security

#endif // WS_SERVER_SECURITY_RATE_LIMITER_HPP
