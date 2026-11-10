package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cthangover/keyserver/internal/authorname"
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
)

type registryAuthor struct {
	Nick      string `json:"nick"`
	NickKey   string `json:"nick_key"`
	UpdatedAt string `json:"updated_at"`
}

type registryKey struct {
	TokenHash string            `json:"token_hash"`
	AuthorID  string            `json:"author_id"`
	Order     string            `json:"order"`
	Receipt   string            `json:"receipt"`
	IssuedAt  string            `json:"issued_at"`
	ExpiresAt string            `json:"expires_at"`
	Sections  []string          `json:"sections"`
	Admin     bool              `json:"admin"`
	Status    string            `json:"status"`
	StatusAt  string            `json:"status_at"`
	Note      string            `json:"note"`
	Consents  []registryConsent `json:"consents,omitempty"`
}

type keyRegistry struct {
	Version  int                       `json:"version"`
	Audience string                    `json:"audience"`
	Reserved []string                  `json:"reserved"`
	Authors  map[string]registryAuthor `json:"authors"`
	Keys     []registryKey             `json:"keys"`
}

func readRegistry(path, audience string, create bool) (*keyRegistry, error) {
	b, err := localfiles.ReadBounded(path, 64<<20)
	if errors.Is(err, os.ErrNotExist) && create {
		return &keyRegistry{Version: 1, Audience: audience, Reserved: []string{}, Authors: map[string]registryAuthor{}, Keys: []registryKey{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read registry: %w", err)
	}
	var r keyRegistry
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return nil, fmt.Errorf("invalid registry JSON: %w", err)
	}
	if err = d.Decode(new(any)); !errors.Is(err, io.EOF) || r.Version != 1 || r.Audience == "" || r.Authors == nil || r.Keys == nil {
		return nil, errors.New("invalid registry v1")
	}
	if audience != "" && r.Audience != audience {
		return nil, errors.New("registry audience differs from issuer/server audience")
	}
	for id, a := range r.Authors {
		if !ticket.ValidSection(id) {
			return nil, errors.New("invalid author_id in registry")
		}
		// Compare names themselves even if a hand edit left nick_key stale.
		a.NickKey = authorname.Key(a.Nick)
		r.Authors[id] = a
	}
	seen := map[string]bool{}
	for _, k := range r.Keys {
		if !validRegistryHash(k.TokenHash) || seen[k.TokenHash] || !validRegistryStatus(k.Status) {
			return nil, errors.New("invalid or duplicate key in registry")
		}
		seen[k.TokenHash] = true
		active := map[string]bool{}
		for _, c := range k.Consents {
			if err := c.validate(); err != nil {
				return nil, fmt.Errorf("invalid registry consent: %w", err)
			}
			if c.WithdrawnAt == "" {
				if active[c.Kind] {
					return nil, errors.New("duplicate active registry consent")
				}
				active[c.Kind] = true
			}
		}
		if k.AuthorID != "" {
			if _, ok := r.Authors[k.AuthorID]; !ok {
				return nil, errors.New("registry key has no author entry")
			}
		}
		for _, at := range []string{k.IssuedAt, k.StatusAt, k.ExpiresAt} {
			if at != "" {
				if _, err = time.Parse(time.RFC3339, at); err != nil {
					return nil, errors.New("invalid date in registry")
				}
			}
		}
	}
	return &r, nil
}

// lockRegistry serializes offline read/check/write cycles: atomic rename alone
// would allow two issuer processes to reserve the same nickname. A stale lock
// after a crash must be removed by the operator after checking no issuer runs.
func lockRegistry(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("registry is locked or unwritable (%s.lock): %w", path, err)
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(path + ".lock")
		return nil, err
	}
	return func() { _ = os.Remove(path + ".lock") }, nil
}

func replacePrivate(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".registry-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, path)
}

// save keeps the previous complete version; neither a failed backup nor a
// failed replacement truncates the live registry. Temp files are mode 0600.
func (r *keyRegistry) save(path string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	old, err := localfiles.ReadBounded(path, 64<<20)
	if err == nil {
		if err = replacePrivate(path+".bak", old); err != nil {
			return fmt.Errorf("registry backup: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return replacePrivate(path, append(b, '\n'))
}

func (r *keyRegistry) checkNick(id, name string, admin bool) error {
	if err := authorname.Validate(name); err != nil {
		return err
	}
	key := authorname.Key(name)
	if !admin {
		if authorname.Reserved(key) {
			return fmt.Errorf("nickname %q is reserved", name)
		}
		for _, reserved := range r.Reserved {
			if key == authorname.Key(reserved) {
				return fmt.Errorf("nickname %q is reserved", name)
			}
		}
	}
	ids := make([]string, 0, len(r.Authors))
	for other := range r.Authors {
		ids = append(ids, other)
	}
	sort.Strings(ids)
	for _, other := range ids {
		a := r.Authors[other]
		if other != id && a.Nick != "" && authorname.Key(a.Nick) == key {
			return fmt.Errorf("nickname %q is taken by another author (%s)", name, other)
		}
	}
	return nil
}

func (r *keyRegistry) newAuthorID() (string, error) {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		id := "a-" + hex.EncodeToString(b[:])
		if _, exists := r.Authors[id]; !exists {
			return id, nil
		}
	}
}

func validRegistryHash(h string) bool {
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == 64 && strings.ToLower(h) == h
}

func validRegistryStatus(s string) bool { return s == "issued" || s == "revoked" || s == "refunded" }

func checkOrder(s string) error {
	if len(s) > 64 {
		return errors.New("--order/--receipt must be printable ASCII, at most 64 characters")
	}
	for _, r := range s {
		if r < 32 || r > 126 {
			return errors.New("--order/--receipt must be printable ASCII, at most 64 characters")
		}
	}
	return nil
}

func registryTokenHash(path string) (string, error) {
	b, err := localfiles.ReadBounded(path, 2048)
	if err != nil {
		return "", err
	}
	raw, err := ticket.Decode(strings.TrimSpace(string(b)))
	if err != nil {
		return "", err
	}
	return ticket.Hash(raw), nil
}

// purgeNames retains the identity and key history, releasing only the nickname.
// Revocation/refund ends retention at status_at or the earlier expiry. An
// issued permanent or active key still keeps the author's nickname reserved.
func (r *keyRegistry) purgeNames(grace time.Duration, now time.Time, dry bool, out io.Writer) bool {
	ids := make([]string, 0, len(r.Authors))
	for id := range r.Authors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	changed := false
	for _, id := range ids {
		a := r.Authors[id]
		if a.Nick == "" {
			continue
		}
		found, expired := false, true
		for _, k := range r.Keys {
			if k.AuthorID != id {
				continue
			}
			found = true
			var end time.Time
			if k.ExpiresAt != "" {
				var err error
				end, err = time.Parse(time.RFC3339, k.ExpiresAt)
				if err != nil {
					expired = false
					break
				}
			}
			if k.Status == "revoked" || k.Status == "refunded" {
				at, err := time.Parse(time.RFC3339, k.StatusAt)
				if err != nil {
					expired = false
					break
				}
				if end.IsZero() || at.Before(end) {
					end = at
				}
			}
			if end.IsZero() || !now.After(end.Add(grace)) {
				expired = false
				break
			}
		}
		if !found || !expired {
			continue
		}
		verb := "deleted nickname"
		if dry {
			verb = "would delete nickname"
		}
		fmt.Fprintf(out, "%s: %s %q\n", verb, id, a.Nick)
		changed = true
		if !dry {
			r.Authors[id] = registryAuthor{UpdatedAt: now.UTC().Format(time.RFC3339)}
		}
	}
	return changed
}
