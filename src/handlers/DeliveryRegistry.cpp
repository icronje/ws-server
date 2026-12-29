#include "DeliveryRegistry.hpp"

#include <mutex>
#include <shared_mutex>

namespace ws::handlers {

void DeliveryRegistry::set_hook(std::uint32_t worker_index, DeliveryHook hook) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    hooks_[worker_index] = std::move(hook);
}

DeliveryHook DeliveryRegistry::hook(std::uint32_t worker_index) const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    const auto it = hooks_.find(worker_index);
    if (it == hooks_.end()) {
        return {};
    }
    return it->second;
}

} // namespace ws::handlers
