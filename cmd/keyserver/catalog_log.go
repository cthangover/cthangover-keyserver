package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

// Only administrative catalog identifiers and versions belong in this log.
// Never serialize complete entries: downloads can contain bearer URLs.
type catalogInventoryLog struct {
	previous string
	printed  bool
}

func (l *catalogInventoryLog) write(ctx context.Context, st *store.Store, logger *log.Logger) error {
	sections, err := st.Sections(ctx, ticket.Claims{Sections: []string{"*"}})
	if err != nil {
		return err
	}
	sort.Strings(sections)
	lines := []string{}
	modCount := 0
	for _, section := range sections {
		entries, err := st.Catalog(ctx, []string{section})
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("section %q (%d mods)", section, len(entries.Mods)))
		for _, raw := range entries.Mods {
			var entry struct {
				ID        string `json:"id"`
				Version   string `json:"version"`
				Downloads []struct {
					Version string `json:"version"`
				} `json:"downloads"`
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				return err
			}
			versions := []string{}
			seen := map[string]bool{}
			for _, download := range entry.Downloads {
				if !seen[download.Version] {
					versions = append(versions, download.Version)
					seen[download.Version] = true
				}
			}
			sort.Strings(versions)
			lines = append(lines, fmt.Sprintf("  mod %q version=%q available=%q", entry.ID, entry.Version, versions))
			modCount++
		}
	}
	lines = append([]string{fmt.Sprintf("%d sections, %d mod entries", len(sections), modCount)}, lines...)
	current := strings.Join(lines, "\n")
	if !l.printed || current != l.previous {
		for _, line := range lines {
			logger.Printf("catalog: %s", line)
		}
		l.previous, l.printed = current, true
	}
	return nil
}
