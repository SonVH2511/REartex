package server

import (
	"fmt"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
	"golang.org/x/sync/singleflight"
)

// Include the DB revision in both the singleflight and retained keys. A
// pre-write build finishing late cannot repopulate the current generation.
type inventoryKey struct {
	taskID, artifactID int64
	revision           uint64
}

type inventorySnapshot[T any] struct {
	value T
	until time.Time
}

type inventoryCache[T any] struct {
	mu      sync.Mutex
	entries map[inventoryKey]inventorySnapshot[T]
	builds  singleflight.Group
}

func (c *inventoryCache[T]) get(key inventoryKey) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	return entry.value, ok && time.Now().Before(entry.until)
}

func (c *inventoryCache[T]) put(key inventoryKey, value T, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.entries == nil {
		c.entries = make(map[inventoryKey]inventorySnapshot[T])
	}
	var oldest inventoryKey
	var first time.Time
	for k, e := range c.entries {
		if !now.Before(e.until) {
			delete(c.entries, k)
			continue
		}
		if k.taskID == key.taskID && k.artifactID == key.artifactID {
			if k.revision > key.revision {
				return
			}
			delete(c.entries, k)
			continue
		}
		if first.IsZero() || e.until.Before(first) {
			oldest, first = k, e.until
		}
	}
	if len(c.entries) >= 64 {
		delete(c.entries, oldest)
	}
	c.entries[key] = inventorySnapshot[T]{value, now.Add(ttl)}
}

type symbolNameCache struct {
	inventoryCache[map[uint64]string]
}

func (c *symbolNameCache) load(pg *db.DB, taskID, aid int64) (map[uint64]string, error) {
	key := inventoryKey{taskID, aid, pg.InventoryRevision(taskID)}
	if names, ok := c.get(key); ok {
		return names, nil
	}
	v, err, _ := c.builds.Do(fmt.Sprint(key), func() (any, error) {
		if names, ok := c.get(key); ok {
			return names, nil
		}
		names, err := pg.ListRESymbolNameMap(taskID, aid, 10000)
		if err == nil {
			c.put(key, names, 15*time.Second)
		}
		return names, err
	})
	if err != nil {
		return nil, err
	}
	return v.(map[uint64]string), nil
}

// Retain only counts, never full graphs. Full requests can share an in-flight
// build with stats, but never receive a cached stats-only response.
type topologyStatsCache struct {
	inventoryCache[re.TopologyStats]
}

func (c *topologyStatsCache) load(id int64, revision uint64, allowSnapshot bool, build func() (*re.BinaryTopology, error)) (*re.BinaryTopology, error) {
	key := inventoryKey{taskID: id, revision: revision}
	if allowSnapshot {
		if stats, ok := c.get(key); ok {
			return &re.BinaryTopology{Stats: stats}, nil
		}
	}
	v, err, _ := c.builds.Do(fmt.Sprint(key), func() (any, error) {
		topo, err := build()
		if err != nil {
			return nil, err
		}
		c.put(key, topo.Stats, 30*time.Second)
		return topo, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*re.BinaryTopology), nil
}
