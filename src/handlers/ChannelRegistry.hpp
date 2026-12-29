// ChannelRegistry - Channel membership for the pub/sub broker.
//
// The registry maps a channel name to the set of connections subscribed to
// it. It is shared between workers, so all access is guarded by a mutex.
//
// A connection is identified by the pair (worker index, connection id) so
// that a broadcast can be dispatched to the owning worker's event loop.

#ifndef WS_SERVER_HANDLERS_CHANNEL_REGISTRY_HPP
#define WS_SERVER_HANDLERS_CHANNEL_REGISTRY_HPP

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ws::handlers {

/// Identifies a connection across the whole server.
struct ConnectionKey {
    std::uint32_t worker_index = 0;
    std::uint64_t connection_id = 0;

    bool operator==(const ConnectionKey &other) const noexcept {
        return worker_index == other.worker_index && connection_id == other.connection_id;
    }
};

/// Hash functor so ConnectionKey can be used in an unordered container.
struct ConnectionKeyHash {
    std::size_t operator()(const ConnectionKey &key) const noexcept {
        std::uint64_t value = key.connection_id * 1099511628211ULL;
        value ^= static_cast<std::uint64_t>(key.worker_index) + 0x9e3779b97f4a7c15ULL +
                 (value << 6) + (value >> 2);
        return static_cast<std::size_t>(value);
    }
};

class ChannelRegistry {
public:
    /// Subscribe a connection to a channel.
    ///
    /// Returns false if the connection was already subscribed.
    bool subscribe(const std::string &channel, const ConnectionKey &connection);

    /// Unsubscribe a connection from a channel.
    ///
    /// Returns false if the connection was not subscribed.
    bool unsubscribe(const std::string &channel, const ConnectionKey &connection);

    /// Remove a connection from every channel it belongs to.
    void remove_connection(const ConnectionKey &connection);

    /// Connections currently subscribed to a channel.
    std::vector<ConnectionKey> subscribers(const std::string &channel) const;

    /// Number of connections subscribed to a channel.
    std::size_t subscriber_count(const std::string &channel) const;

    /// Number of channels with at least one subscriber.
    std::size_t channel_count() const;

    /// Drop every channel that has no subscribers left.
    void prune_empty_channels();

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::unordered_set<ConnectionKey, ConnectionKeyHash>> channels_;
};

} // namespace ws::handlers

#endif // WS_SERVER_HANDLERS_CHANNEL_REGISTRY_HPP
