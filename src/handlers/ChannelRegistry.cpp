#include "ChannelRegistry.hpp"

namespace ws::handlers {

bool ChannelRegistry::subscribe(const std::string &channel, const ConnectionKey &connection) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto &subscribers = channels_[channel];
    return subscribers.insert(connection).second;
}

bool ChannelRegistry::unsubscribe(const std::string &channel, const ConnectionKey &connection) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = channels_.find(channel);
    if (it == channels_.end()) {
        return false;
    }
    const bool removed = it->second.erase(connection) > 0;
    if (it->second.empty()) {
        channels_.erase(it);
    }
    return removed;
}

void ChannelRegistry::remove_connection(const ConnectionKey &connection) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = channels_.begin(); it != channels_.end();) {
        it->second.erase(connection);
        if (it->second.empty()) {
            it = channels_.erase(it);
        } else {
            ++it;
        }
    }
}

std::vector<ConnectionKey> ChannelRegistry::subscribers(const std::string &channel) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ConnectionKey> result;
    const auto it = channels_.find(channel);
    if (it == channels_.end()) {
        return result;
    }
    result.reserve(it->second.size());
    result.insert(result.end(), it->second.begin(), it->second.end());
    return result;
}

std::size_t ChannelRegistry::subscriber_count(const std::string &channel) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = channels_.find(channel);
    return it == channels_.end() ? 0U : it->second.size();
}

std::size_t ChannelRegistry::channel_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return channels_.size();
}

void ChannelRegistry::prune_empty_channels() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = channels_.begin(); it != channels_.end();) {
        if (it->second.empty()) {
            it = channels_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace ws::handlers
