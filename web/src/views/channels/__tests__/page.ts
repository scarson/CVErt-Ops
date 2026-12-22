// ABOUTME: Loads the channel pages before a spec mounts one of them.
// ABOUTME: The routes load them on demand, which on a busy machine can take longer than a test may.

import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'

export { mountAt, signIn } from '@/__tests__/page'
