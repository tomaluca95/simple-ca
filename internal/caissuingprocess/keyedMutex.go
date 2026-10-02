package caissuingprocess

import "sync"

// keyedMutex serializes work per key: a second holder of the same key waits
// until the first is done, holders of different keys never wait on each
// other. The zero value is ready to use.
type keyedMutex struct {
	mu      sync.Mutex
	holders map[string]*keyedMutexEntry
}

type keyedMutexEntry struct {
	mu      sync.Mutex
	waiting int
}

// lock takes the lock for key and returns the function that releases it.
func (keyed *keyedMutex) lock(key string) func() {
	keyed.mu.Lock()
	if keyed.holders == nil {
		keyed.holders = map[string]*keyedMutexEntry{}
	}
	entry, held := keyed.holders[key]
	if !held {
		entry = &keyedMutexEntry{}
		keyed.holders[key] = entry
	}
	entry.waiting++
	keyed.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		keyed.mu.Lock()
		entry.waiting--
		if entry.waiting == 0 {
			delete(keyed.holders, key)
		}
		keyed.mu.Unlock()
	}
}
