package server

import (
	"testing"

	"github.com/Autumn-27/artex/re"
)

func TestGoalGateCheckForDomain_PentestVsRE(t *testing.T) {
	// Pentest tasks still reject targetless/short goals
	if err := goalGateCheckForDomain(re.DomainPentest, "Reverse engineer firmware.bin header layout", true); err == nil {
		t.Fatal("expected Pentest goal gate to reject short/URL-less goal")
	}
	// RE tasks accept artifact-backed or structured analytical goals without requiring an HTTP URL
	if err := goalGateCheckForDomain(re.DomainRE, "Document the U-Boot firmware partition layout and entry point", true); err != nil {
		t.Fatalf("expected RE goal gate to accept analytical goal, got: %v", err)
	}
	if err := goalGateCheckForDomain(re.DomainRE, "too short", false); err == nil {
		t.Fatal("expected RE goal gate to reject <20 char ambiguous goal")
	}
}

func TestRESymbolNameCacheIsolatedByTask(t *testing.T) {
	keyA := symNameCacheKey{taskID: 901, artifactID: 55}
	keyB := symNameCacheKey{taskID: 902, artifactID: 55}
	reSymNameCache.Store(keyA, symNameCacheEntry{names: map[uint64]string{0x1000: "renamed_by_A"}})
	reSymNameCache.Store(keyB, symNameCacheEntry{names: map[uint64]string{0x1000: "sub_1000"}})
	t.Cleanup(func() {
		invalidateRESymbolNameCache(901, 55)
		invalidateRESymbolNameCache(902, 55)
	})

	invalidateRESymbolNameCache(901, 55)
	if _, ok := reSymNameCache.Load(keyA); ok {
		t.Fatal("expected task A cache entry invalidated")
	}
	vB, ok := reSymNameCache.Load(keyB)
	if !ok || vB.(symNameCacheEntry).names[0x1000] != "sub_1000" {
		t.Fatalf("expected task B cache entry preserved & isolated, got ok=%v val=%+v", ok, vB)
	}
}

func TestShouldMarkIDBOpSyncedRequiresSaved(t *testing.T) {
	if shouldMarkIDBOpSynced(false, true) {
		t.Fatal("op must stay pending when IDA save failed even if rItem.OK is true")
	}
	if shouldMarkIDBOpSynced(true, false) {
		t.Fatal("op must stay pending when rItem.OK is false")
	}
	if !shouldMarkIDBOpSynced(true, true) {
		t.Fatal("op must be marked synced only when both saved and rItem.OK are true")
	}
}
