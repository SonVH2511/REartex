package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strconv"
)

var ErrArchiveSourceCollision = errors.New("archived source ID already in use")
var archivedSourceRef = regexp.MustCompile(`(?i)\bsrc\s*:\s*([0-9]+)\b`)

// Older v4 restores could rewind a sequence while a second task was archived.
// Leave the live owner and the original manifest alone. Only remap structured
// source links. Rewriting a report, an analyst's notes or a quote is unsafe.
func recoverArchivedSourceIDs(tx *sql.Tx, snap *TaskArchiveSnapshot) (map[string]json.RawMessage, []string, error) {
	tables := snap.Tables
	raw := tables["re_intel_sources"]
	if rawRowCount(raw) == 0 {
		return tables, nil, nil
	}
	rows, err := tx.Query(`SELECT live.id,live.task_id FROM re_intel_sources live
        JOIN json_to_recordset($1::json) AS archived(id bigint) USING(id) ORDER BY live.id`, string(raw))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var collisions []int64
	for rows.Next() {
		var id, owner int64
		if err := rows.Scan(&id, &owner); err != nil {
			return nil, nil, err
		}
		if owner == snap.TaskID {
			return nil, nil, fmt.Errorf("%w: task %d already owns src:%d", ErrArchiveSourceCollision, owner, id)
		}
		collisions = append(collisions, id)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(collisions) == 0 {
		return tables, nil, nil
	}

	mapping := make(map[int64]int64, len(collisions))
	for _, id := range collisions {
		mapping[id] = 0
	}
	for table, raw := range tables {
		for _, ref := range archivedSourceRef.FindAllSubmatch(raw, -1) {
			id, _ := strconv.ParseInt(string(ref[1]), 10, 64)
			if _, matches := mapping[id]; matches {
				return nil, nil, fmt.Errorf("%w: src:%d occurs in %s text, review references before restoring", ErrArchiveSourceCollision, id, table)
			}
		}
	}
	sources, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	reserved := make(map[int64]bool, len(sources))
	for _, row := range sources {
		id, _ := jsonInt64(row["id"])
		reserved[id] = true
	}
	var warnings []string
	for _, id := range collisions {
		// A rewound sequence can also hit a different, still-reserved ID.
		// Consume only forward values and bound retries on an inconsistent DB.
		for attempt := 0; attempt <= len(sources)+64; attempt++ {
			var next int64
			var taken bool
			if err := tx.QueryRow(`WITH candidate AS (SELECT nextval(pg_get_serial_sequence('re_intel_sources','id')) AS n)
                SELECT n,EXISTS(SELECT 1 FROM re_intel_sources WHERE id=n) FROM candidate`).Scan(&next, &taken); err != nil {
				return nil, nil, err
			}
			if taken || reserved[next] {
				continue
			}
			mapping[id] = next
			warnings = append(warnings, fmt.Sprintf("archived src:%d was already in use and is now src:%d in task %d", id, next, snap.TaskID))
			break
		}
		if mapping[id] == 0 {
			return nil, nil, fmt.Errorf("%w: cannot reserve a replacement for src:%d", ErrArchiveSourceCollision, id)
		}
	}
	rewrite := func(record map[string]any, key string) {
		id, ok := jsonInt64(record[key])
		if ok && mapping[id] != 0 {
			record[key] = mapping[id]
		}
	}
	for _, row := range sources {
		rewrite(row, "id")
		rewrite(row, "cited_source_id")
	}
	out := maps.Clone(tables)
	out["re_intel_sources"], err = json.Marshal(sources)
	if err != nil {
		return nil, nil, err
	}
	if rawRowCount(tables["re_intel_claims"]) > 0 {
		claims, err := decodeArchiveRows(tables["re_intel_claims"])
		if err != nil {
			return nil, nil, err
		}
		for _, row := range claims {
			links, ok := row["evidence_links"].([]any)
			if !ok {
				return nil, nil, fmt.Errorf("%w: unrecognized evidence links", ErrArchiveSourceCollision)
			}
			for _, link := range links {
				fields, ok := link.(map[string]any)
				if !ok {
					return nil, nil, fmt.Errorf("%w: unrecognized source link", ErrArchiveSourceCollision)
				}
				rewrite(fields, "source_id")
				rewrite(fields, "cited_original_source_id")
			}
		}
		out["re_intel_claims"], err = json.Marshal(claims)
		if err != nil {
			return nil, nil, err
		}
	}
	return out, warnings, nil
}
