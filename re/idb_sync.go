package re

import "fmt"

// RecordIDBSync updates only unambiguous, persisted ledger entries. A partial
// response has no positional meaning: its first item can belong to any op.
func RecordIDBSync(ops []IDBOp, results []IDBOpResult, saved bool, mark func(int64, bool) error) (int, []string) {
	expected := make(map[int64]int, len(ops))
	for i := range ops {
		ops[i].SyncedToIDB = false
		expected[ops[i].ID]++
	}
	var warnings []string
	byID := make(map[int64]*IDBOpResult, len(results))
	for i := range results {
		item := &results[i]
		switch {
		case item.ID <= 0:
			warnings = append(warnings, fmt.Sprintf("result %d has no valid operation ID", i+1))
		case expected[item.ID] == 0:
			warnings = append(warnings, fmt.Sprintf("unexpected operation ID %d", item.ID))
		default:
			if _, exists := byID[item.ID]; exists {
				// A nil entry remains ambiguous even if a third copy arrives.
				byID[item.ID] = nil
			} else {
				byID[item.ID] = item
			}
		}
	}
	synced := 0
	for i := range ops {
		op := &ops[i]
		result, found := byID[op.ID]
		var problem string
		switch {
		case op.ID <= 0 || expected[op.ID] != 1:
			problem = "invalid or duplicate input ID"
		case !found:
			problem = "missing result"
		case result == nil:
			problem = "duplicate results"
		case !result.OK || result.Error != "":
			problem = result.Error
			if problem == "" {
				problem = "operation rejected"
			}
		case !saved:
			continue // caller reports the save failure once for the batch
		default:
			if err := mark(op.ID, true); err != nil {
				problem = fmt.Sprintf("mark synced failed: %v", err)
			} else {
				op.SyncedToIDB = true
				synced++
				continue
			}
		}
		warnings = append(warnings, fmt.Sprintf("operation %d (%s@0x%x): %s", op.ID, op.OpKind, op.VA, problem))
	}
	return synced, warnings
}

// IDBBatchSynced is shared by both clients. The counts only include verified
// ledger writes, never just the number of response items.
func IDBBatchSynced(saved bool, total, synced, upsertErrors int) bool {
	return saved && total > 0 && synced == total && upsertErrors == 0
}
