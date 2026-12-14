package server

import (
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/re"
	"golang.org/x/sync/singleflight"
)

// Verified/active counts depend on the exact nodes selected for the map.
// Retain only the counters, never the graph or its source data.
type topologyStatsCache struct {
	mu      sync.Mutex
	entries map[int64]topologySnapshot
	builds  singleflight.Group
}

type topologySnapshot struct {
	stats re.TopologyStats
	until time.Time
}

func (c *topologyStatsCache) load(id int64, allowSnapshot bool, build func() (*re.BinaryTopology, error)) (*re.BinaryTopology, error) {
	if allowSnapshot {
		c.mu.Lock()
		entry, ok := c.entries[id]
		c.mu.Unlock()
		if ok && time.Now().Before(entry.until) {
			return &re.BinaryTopology{Stats: entry.stats}, nil
		}
	}
	// Full map requests always compute fresh data, but a simultaneous Overview
	// request can share that build. Focused and per-artifact maps bypass this.
	v, err, _ := c.builds.Do(strconv.FormatInt(id, 10), func() (any, error) {
		topo, err := build()
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		now := time.Now()
		if c.entries == nil {
			c.entries = make(map[int64]topologySnapshot)
		}
		for k, e := range c.entries {
			if !now.Before(e.until) {
				delete(c.entries, k)
			}
		}
		c.entries[id] = topologySnapshot{topo.Stats, now.Add(30 * time.Second)}
		return topo, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*re.BinaryTopology), nil
}
