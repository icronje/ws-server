// DeliveryRegistry - Resolves a connection id to its owning worker.
//
// When a publish fans out across workers, the publisher only knows the
// subscriber's worker index and connection id. The DeliveryRegistry maps the
// worker index to that worker's delivery hook, so a cross-worker delivery can
// be resolved to the right socket on the right thread.
//
// The registry is written once at worker startup and read-only afterwards, so
// lookups need no lock beyond a shared_mutex read lock.

#ifndef WS_SERVER_HANDLERS_DELIVERY_REGISTRY_HPP
#define WS_SERVER_HANDLERS_DELIVERY_REGISTRY_HPP

#include <cstdint>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>

#include "handlers/DeliveryHook.hpp"

namespace ws::handlers {

class DeliveryRegistry {
public:
    /// Install the delivery hook of a worker.
    void set_hook(std::uint32_t worker_index, DeliveryHook hook);

    /// The delivery hook of a worker, or an empty functor when unknown.
    DeliveryHook hook(std::uint32_t worker_index) const;

private:
    mutable std::shared_mutex mutex_;
    std::unordered_map<std::uint32_t, DeliveryHook> hooks_;
};

} // namespace ws::handlers

#endif // WS_SERVER_HANDLERS_DELIVERY_REGISTRY_HPP
