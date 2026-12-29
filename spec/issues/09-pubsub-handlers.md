# 09: Pub/Sub Handlers - Echo, Subscribe, Publish

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement demo domain handlers (Echo + Pub/Sub):
- `EchoAndPubSub.cpp` with handler functions registered via `register_echo_pubsub_handlers(MessageRouter&)`
- **Ping (opcode 1)**: Echo payload back as Pong (opcode 2)
- **Subscribe (opcode 4)**: Parse JSON `{channel, req_id}`, check read permission (bit 0), add to session subscriptions[], register in ChannelRegistry, send Ack
- **Unsubscribe (opcode 5)**: Parse JSON `{channel, req_id}`, remove from session + ChannelRegistry, send Ack
- **Publish (opcode 6)**: Parse JSON `{channel, data, req_id}`, check write permission (bit 1), build event envelope, broadcast via ChannelRegistry.broadcast(), send Ack
- **Echo (opcode 16)**: Echo payload back with same opcode
- **ChannelRegistry**: `subscribe/unsubscribe/broadcast(channel_hash, loop_index, ws)` with mutex-protected `unordered_map<channel_hash, vector<Subscriber>>`
- **Broadcast**: Copy recipients under lock, then `LoopDispatcher::defer_to_loop()` send on each recipient's loop
- FNV1a64 hash for channel names (`org:{id}:{topic}`)

**Blocked by:** 02, 03, 04, 06, 07

**Status:** ready-for-agent

- [ ] Ping → Pong roundtrip works
- [ ] Subscribe: valid channel + permission → Ack + added to registry
- [ ] Subscribe: no read permission → Error FORBIDDEN
- [ ] Subscribe: duplicate → Ack "already_subscribed"
- [ ] Unsubscribe: removes from session + registry
- [ ] Publish: valid + write permission → broadcasts to all subscribers + Ack
- [ ] Publish: no write permission → Error FORBIDDEN
- [ ] Subscriber receives broadcast event with correct data
- [ ] Echo (opcode 16) returns same payload
