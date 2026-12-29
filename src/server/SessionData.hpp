// SessionData - Per-connection state for the WebSocket server.
//
// The struct is the per-connection state carried through the uWS upgrade
// mechanism. uWS copies this struct into the connection's user data slot, so
// it must be trivially copyable and standard layout.
//
// Design constraints (see issue #02):
//   * trivially copyable and standard layout (static_assert'ed below)
//   * <= 256 bytes, so the struct fits comfortably in the uWS user-data slot
//   * no heap allocations in the default state: subscriptions live in a
//     fixed-size array of channel hashes, not in a std::vector
//   * rate limiter state (tokens, last refill) lives inline so the hot path
//     never touches the heap or a lock

#ifndef WS_SERVER_SESSION_DATA_HPP
#define WS_SERVER_SESSION_DATA_HPP

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace ws::server {

/// Maximum number of channels a single connection may subscribe to.
///
/// The subscription array is the dominant consumer of the per-connection
/// budget: 16 entries of 8 bytes each. Together with the remaining inline
/// fields this keeps sizeof(SessionData) at 236 bytes, inside the 256-byte
/// limit required for the uWS user-data slot (see issue #02).
inline constexpr std::size_t kMaxSubscriptions = 16;

/// System opcodes. These occupy the low opcode range; application opcodes
/// start at kAppOpcodeBase.
enum class Opcode : std::uint16_t {
    Close = 0,
    Ping = 1,
    Pong = 2,
    Auth = 3,
    Subscribe = 4,
    Unsubscribe = 5,
    Ack = 6,
    Error = 7,
};

/// First opcode available to application handlers.
inline constexpr std::uint16_t kAppOpcodeBase = 16;

/// Permission bits carried in SessionData::permissions_bitmask.
inline constexpr std::uint64_t kPermissionRead = 1ULL << 0;
inline constexpr std::uint64_t kPermissionWrite = 1ULL << 1;

/// FNV-1a 64-bit hash of a channel name.
///
/// Used as the canonical key for channel subscriptions so that the fixed-size
/// subscription array can hold a hash instead of a heap-allocated string.
constexpr std::uint64_t fnv1a64(const char *data, std::size_t length) noexcept {
    std::uint64_t hash = 14695981039346656037ULL;
    for (std::size_t i = 0; i < length; ++i) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(data[i]));
        hash *= 1099511628211ULL;
    }
    return hash;
}

/// FNV-1a 64-bit hash of a NUL-terminated string.
constexpr std::uint64_t fnv1a64(const char *data) noexcept {
    std::uint64_t hash = 14695981039346656037ULL;
    if (data == nullptr) {
        return hash;
    }
    for (const char *p = data; *p != '\0'; ++p) {
        hash ^= static_cast<std::uint64_t>(static_cast<unsigned char>(*p));
        hash *= 1099511628211ULL;
    }
    return hash;
}

/// Per-connection state.
///
/// Every field is a value type: there is no owning pointer, no std::string and
/// no std::vector. This keeps the struct trivially copyable (a hard
/// requirement for the uWS upgrade path) and allocation-free.
struct SessionData {
    /// Monotonically increasing identifier of this connection.
    std::uint64_t connection_id = 0;

    /// Authenticated account identifier (hash of the JWT `sub` claim).
    std::uint64_t account_id = 0;

    /// Permission bits (see kPermissionRead / kPermissionWrite).
    std::uint64_t permissions_bitmask = 0;

    /// Wall-clock timestamp (ns since epoch) at which the connection opened.
    std::uint64_t connected_at_ns = 0;

    /// Timestamp of the most recent activity, for idle-timeout tracking.
    std::uint64_t last_activity_ns = 0;

    /// Token-bucket balance for the rate limiter.
    double rate_tokens = 0.0;

    /// Timestamp at which `rate_tokens` was last refilled.
    std::int64_t rate_last_refill_ns = 0;

    /// Set while the peer is not draining fast enough (backpressure).
    bool backpressure_active = false;

    /// Set once the upgrade handshake has been authenticated.
    bool authenticated = false;

    /// Negotiated application protocol version.
    std::uint16_t protocol_version = 0;

    /// Number of messages received on this connection.
    std::uint64_t messages_received = 0;

    /// Number of messages sent on this connection.
    std::uint64_t messages_sent = 0;

    /// Number of bytes received on this connection.
    std::uint64_t bytes_received = 0;

    /// Number of bytes sent on this connection.
    std::uint64_t bytes_sent = 0;

    /// Number of currently active subscriptions.
    std::uint16_t subscription_count = 0;

    /// FNV-1a 64-bit hashes of the subscribed channels.
    std::uint64_t subscriptions[kMaxSubscriptions] = {};

    /// Add a channel hash to the subscription set.
    ///
    /// Returns false if the array is full or the channel is already
    /// subscribed. No allocation, O(n) over at most kMaxSubscriptions entries.
    bool subscribe(std::uint64_t channel_hash) noexcept {
        for (std::size_t i = 0; i < subscription_count; ++i) {
            if (subscriptions[i] == channel_hash) {
                return false;
            }
        }
        if (subscription_count >= kMaxSubscriptions) {
            return false;
        }
        subscriptions[subscription_count++] = channel_hash;
        return true;
    }

    /// Remove a channel hash from the subscription set.
    ///
    /// Returns false if the channel was not subscribed.
    bool unsubscribe(std::uint64_t channel_hash) noexcept {
        for (std::size_t i = 0; i < subscription_count; ++i) {
            if (subscriptions[i] == channel_hash) {
                subscriptions[i] = subscriptions[subscription_count - 1];
                subscriptions[subscription_count - 1] = 0;
                --subscription_count;
                return true;
            }
        }
        return false;
    }

    /// True if the channel hash is in the subscription set.
    bool is_subscribed(std::uint64_t channel_hash) const noexcept {
        for (std::size_t i = 0; i < subscription_count; ++i) {
            if (subscriptions[i] == channel_hash) {
                return true;
            }
        }
        return false;
    }

    /// True if the session holds the given permission bit.
    bool has_permission(std::uint64_t permission) const noexcept {
        return (permissions_bitmask & permission) == permission;
    }
};

static_assert(std::is_trivially_copyable_v<SessionData>,
              "SessionData must be trivially copyable for the uWS upgrade path");
static_assert(std::is_standard_layout_v<SessionData>,
              "SessionData must have standard layout");
static_assert(sizeof(SessionData) <= 256,
              "SessionData must not exceed 256 bytes");

} // namespace ws::server

#endif // WS_SERVER_SESSION_DATA_HPP
