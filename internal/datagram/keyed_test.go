package datagram

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestKeyedQueueProtectsNewDestinationAndBoundsMetadata(t *testing.T) {
	r := NewResources(8, 1<<20)
	defer r.Close()
	q := NewKeyedQueue(8, 65000, time.Second, r)
	defer q.Close()
	large := bytes.Repeat([]byte{1}, 1200)
	for i := 0; i < 8; i++ {
		if !q.PushKeyCopy([]byte("bulk"), large) {
			t.Fatal("single flow lost capacity")
		}
	}
	if !q.PushKeyCopy([]byte("dns"), []byte("query")) {
		t.Fatal("bulk excluded new flow")
	}
	found := false
	for i := 0; i < 2; i++ {
		p, ok := q.TryPop()
		if !ok {
			t.Fatal("missing packet")
		}
		found = found || string(p.Data) == "query"
		p.Release()
	}
	if !found || q.Stats().EvictedDrops != 1 {
		t.Fatal("interactive flow not scheduled", q.Stats())
	}
	for i := 0; i < 1000; i++ {
		key := []byte{byte(i >> 8), byte(i)}
		q.PushKeyCopy(key, []byte{1})
		if p, ok := q.TryPop(); ok {
			p.Release()
		}
		if len(q.flows) > 8 {
			t.Fatal("unbounded flow metadata")
		}
	}
	q.Close()
	if r.Stats().BufferBytes != r.Stats().CachedBytes {
		t.Fatal("owned packet leaked")
	}
}

func TestKeyedQueueOwnsKeyAndExpires(t *testing.T) {
	r := NewResources(2, 262144)
	defer r.Close()
	q := NewKeyedQueue(2, 65000, time.Millisecond, r)
	defer q.Close()
	key := []byte("one")
	if !q.PushKeyCopy(key, []byte{1}) {
		t.Fatal("admission failed")
	}
	key[0] = 'x'
	if q.flows["one"] == nil {
		t.Fatal("borrowed key escaped")
	}
	q.Expire(time.Now().Add(time.Second))
	if p, ok := q.TryPop(); ok {
		p.Release()
		t.Fatal("expired packet retained")
	}
	if q.Stats().ExpiredDrops != 1 {
		t.Fatal(q.Stats())
	}
}

func TestKeyedQueuePreservesOrderWithinDestination(t *testing.T) {
	q := NewKeyedQueue(8, 65000, time.Second, nil)
	defer q.Close()
	for _, x := range []struct{ key, data string }{{"one", "a"}, {"one", "b"}, {"two", "x"}, {"two", "y"}} {
		if !q.PushKeyCopy([]byte(x.key), []byte(x.data)) {
			t.Fatal("admission failed")
		}
	}
	for _, want := range []string{"a", "x", "b", "y"} {
		p, ok := q.TryPop()
		if !ok || string(p.Data) != want {
			t.Fatalf("got %q, want %q", p.Data, want)
		}
		p.Release()
	}
}

func TestKeyedQueueRejectedKeysNotRetained(t *testing.T) {
	r := NewResources(8, 262144)
	defer r.Close()
	q := NewKeyedQueue(8, 65000, time.Second, r)
	defer q.Close()
	var held []Packet
	for i := 0; i < 4; i++ {
		p, err := r.Borrow(65536)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, p)
	}
	for i := 0; i < 1000; i++ {
		if q.PushKeyCopy([]byte{byte(i >> 8), byte(i)}, []byte{1}) {
			t.Fatal("ignored process resource budget")
		}
	}
	if len(q.flows) != 0 || q.Stats().Packets != 0 {
		t.Fatal("rejected key retained")
	}
	for i := range held {
		held[i].Release()
	}
	if !q.PushKeyCopy([]byte("recovered"), []byte{1}) {
		t.Fatal("queue failed to recover after resource release")
	}
}

func TestKeyedQueueConcurrentCloseReturnsBuffers(t *testing.T) {
	r := NewResources(8, 1<<20)
	defer r.Close()
	q := NewKeyedQueue(16, 65000, time.Second, r)
	var workers sync.WaitGroup
	for producer := 0; producer < 4; producer++ {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			for i := 0; i < 1000; i++ {
				q.PushKeyCopy([]byte{byte(id), byte(i)}, []byte{byte(i)})
			}
		}(producer)
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for i := 0; i < 1000; i++ {
			if p, ok := q.TryPop(); ok {
				p.Release()
			}
		}
	}()
	q.Close()
	workers.Wait()
	if q.Stats().Packets != 0 || len(q.flows) != 0 || r.Stats().BufferBytes != r.Stats().CachedBytes {
		t.Fatal("close retained packet or target ownership")
	}
	if q.PushKeyCopy([]byte("after"), []byte{1}) {
		t.Fatal("closed queue accepted packet")
	}
}
