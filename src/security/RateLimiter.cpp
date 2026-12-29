#include "RateLimiter.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace ws::security {

namespace {

/// Current time in nanoseconds since the epoch.
std::int64_t now_ns() noexcept {
    return static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

} // namespace

void RateLimiter::init(server::SessionData &state) const noexcept {
    state.rate_tokens = config_.burst_capacity;
    state.rate_last_refill_ns = now_ns();
}

bool RateLimiter::try_consume(server::SessionData &state) const noexcept {
    // Hot path: a full bucket needs no refill computation.
    if (state.rate_tokens >= 1.0) {
        --state.rate_tokens;
        return true;
    }

    const std::int64_t now = now_ns();
    const std::int64_t elapsed_ns = now - state.rate_last_refill_ns;
    const std::int64_t refill_interval_ns = config_.refill_interval_ms * 1000000;

    // Refill only once the configured interval has elapsed, to keep the hot
    // path free of floating-point work.
    if (elapsed_ns < refill_interval_ns) {
        return false;
    }

    const double elapsed_seconds = static_cast<double>(elapsed_ns) / 1e9;
    const double refill = elapsed_seconds * config_.tokens_per_second;

    state.rate_tokens = std::min(config_.burst_capacity, state.rate_tokens + refill);
    state.rate_last_refill_ns = now;

    if (state.rate_tokens >= 1.0) {
        --state.rate_tokens;
        return true;
    }
    return false;
}

void RateLimiter::reset(server::SessionData &state) const noexcept {
    state.rate_tokens = config_.burst_capacity;
    state.rate_last_refill_ns = now_ns();
}

} // namespace ws::security
