package main

import (
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Files of one issued key: the bearer, its registration and the GUI's
// profile for renewal. The nickname is plain text in the profile and
// encrypted inside the bearer, so both leave together.
const (
	recordSuffix  = ".record.json"
	profileSuffix = ".user.json"
)

// DefaultPurgeGrace keeps an expired key's files for renewal and refunds.
// The public privacy policy of the official catalog promises the same term.
const DefaultPurgeGrace = 30 * 24 * time.Hour

type purgeReport struct {
	Deleted   int // keys whose files were removed (or would be, in a dry run)
	Active    int // not expired, or still inside the grace period
	Permanent int // keys without an expiry date
	Unknown   int // expiry could not be established: kept, never guessed
}

// purgeExpired removes the files of keys that expired more than grace ago.
// A key's expiry comes from the bearer itself (decrypted with the server keys
// of the same master pair); a profile without its bearer is judged by its own
// expires_at. Anything that cannot be read is kept and reported.
func purgeExpired(dir string, s ticket.Server, grace time.Duration, now time.Time, dryRun bool, out io.Writer) (purgeReport, error) {
	var report purgeReport
	info, err := os.Stat(dir)
	if err != nil {
		return report, err
	}
	if !info.IsDir() {
		return report, errors.New("--dir is not a directory")
	}
	bases := map[string]bool{}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Symbolic links and other special files are never followed or removed.
		if !d.Type().IsRegular() {
			return nil
		}
		switch {
		case strings.HasSuffix(path, ".token"):
			bases[path] = true
		case strings.HasSuffix(path, ".token"+profileSuffix):
			bases[strings.TrimSuffix(path, profileSuffix)] = true
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	sorted := make([]string, 0, len(bases))
	for base := range bases {
		sorted = append(sorted, base)
	}
	sort.Strings(sorted)
	for _, base := range sorted {
		expires, known, why := keyExpiry(base, s)
		switch {
		case !known:
			report.Unknown++
			fmt.Fprintf(out, "kept (expiry unknown: %s): %s\n", why, base)
			continue
		case expires.IsZero():
			report.Permanent++
			continue
		case now.Before(expires.Add(grace)):
			report.Active++
			continue
		}
		report.Deleted++
		verb := "deleted"
		if dryRun {
			verb = "would delete"
		}
		fmt.Fprintf(out, "%s: %s (expired %s)\n", verb, base, expires.UTC().Format("2006-01-02"))
		if dryRun {
			continue
		}
		// The profile goes first: it holds the nickname in plain text.
		for _, path := range []string{base + profileSuffix, base, base + recordSuffix} {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return report, err
			}
		}
	}
	return report, nil
}

// keyExpiry returns the expiry of one issued key; a zero time means permanent.
func keyExpiry(base string, s ticket.Server) (time.Time, bool, string) {
	if b, err := localfiles.ReadBounded(base, 4096); err == nil {
		raw, err := ticket.Decode(strings.TrimSpace(string(b)))
		if err != nil {
			return time.Time{}, false, "not a key file"
		}
		var r ticket.Record
		if err = localfiles.ReadJSON(base+recordSuffix, &r); err != nil {
			return time.Time{}, false, "registration " + filepath.Base(base+recordSuffix) + " missing or unreadable"
		}
		c, err := ticket.Inspect(s, r, raw)
		if err != nil {
			return time.Time{}, false, "issued by another master pair or damaged"
		}
		if c.ExpiresAt == 0 {
			return time.Time{}, true, ""
		}
		return time.Unix(c.ExpiresAt, 0), true, ""
	} else if !errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, "key file unreadable"
	}
	b, err := localfiles.ReadBounded(base+profileSuffix, 65536)
	if err != nil {
		return time.Time{}, false, "profile unreadable"
	}
	var p struct {
		Format    string  `json:"format"`
		ExpiresAt *string `json:"expires_at"`
	}
	if err = json.Unmarshal(b, &p); err != nil || p.Format != "cthangover-keyissuer-user-v1" || p.ExpiresAt == nil {
		return time.Time{}, false, "not a keyissuer profile"
	}
	if *p.ExpiresAt == "" {
		return time.Time{}, true, ""
	}
	t, err := time.Parse(time.RFC3339, *p.ExpiresAt)
	if err != nil {
		return time.Time{}, false, "profile expiry is not RFC3339"
	}
	return t, true, ""
}
