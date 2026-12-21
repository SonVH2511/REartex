package db

import "sync"

// Process-local read invalidation, scoped to the DB used by all writers.
// Shared artifact rows can affect multiple tasks. For those writes (id zero)
// advance the floor for every task without enumerating task associations.
// These counters are not persisted versions or substitutes for report CAS.
type inventoryRevisions struct {
	mu          sync.Mutex
	next, floor uint64
	tasks       map[int64]uint64
}

func (d *DB) InventoryRevision(taskID int64) uint64 {
	v := &d.inventory
	v.mu.Lock()
	defer v.mu.Unlock()
	return max(v.floor, v.tasks[taskID])
}

// Call after a successful statement or commit, including internal writes.
func (d *DB) inventoryChanged(taskID int64) {
	v := &d.inventory
	v.mu.Lock()
	defer v.mu.Unlock()
	v.next++
	if _, known := v.tasks[taskID]; taskID <= 0 || (!known && len(v.tasks) >= 512) {
		v.floor = v.next
		clear(v.tasks)
		return
	}
	if v.tasks == nil {
		v.tasks = make(map[int64]uint64)
	}
	v.tasks[taskID] = v.next
}
