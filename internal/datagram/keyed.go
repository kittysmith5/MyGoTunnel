package datagram

import (
	"sync"
	"time"
)

// KeyedQueue adds a producer-side target index to FairQueue. Target metadata is
// bounded by packet capacity and empty entries are reclaimed under pressure.
// Keys and packets supplied to PushKeyCopy may be immediately reused by callers.
type KeyedQueue struct {
	*FairQueue
	mu    sync.Mutex
	flows map[string]*FairFlow
	limit int
}

func NewKeyedQueue(packets, bytes int, age time.Duration, resources *Resources) *KeyedQueue {
	return &KeyedQueue{FairQueue: NewFairQueue(packets, bytes, age, resources), flows: make(map[string]*FairFlow), limit: packets}
}

func (q *KeyedQueue) reap() {
	q.FairQueue.mu.Lock()
	defer q.FairQueue.mu.Unlock()
	for key, flow := range q.flows {
		if flow.packets == 0 {
			delete(q.flows, key)
		}
	}
}

func (q *KeyedQueue) PushKeyCopy(key, data []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if flow := q.flows[string(key)]; flow != nil {
		return flow.PushCopy(data)
	}
	if len(q.flows) >= q.limit {
		q.reap()
	}
	flow := q.NewFlow()
	if !flow.PushCopy(data) {
		return false
	}
	// Admission may empty a victim. Reclaim it before retaining a copied key.
	if len(q.flows) >= q.limit {
		q.reap()
	}
	q.flows[string(key)] = flow
	return true
}

func (q *KeyedQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.FairQueue.Close()
	clear(q.flows)
}
