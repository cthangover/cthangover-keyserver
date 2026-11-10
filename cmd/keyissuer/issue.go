package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"cthangover/keyserver/internal/authorname"
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
)

func issueCommand(f *flag.FlagSet, args []string) error {
	issuerPath := f.String("issuer", "keys/issuer.json", "offline issuer configuration")
	registryPath := f.String("registry", "", "offline registry (default registry.json beside issuer)")
	user := f.String("user", "", "user nickname (stored encrypted)")
	authorID := f.String("author-id", "", "stable publisher identity; reuse on renewal")
	newAuthor := f.Bool("new-author", false, "generate a new stable author identity in the registry")
	admin := f.Bool("admin", false, "catalog administrator; requires --expires")
	sections := f.String("sections", "", "comma-separated section IDs or masks")
	expiry := f.String("expires", "", "RFC3339 expiry; omit for a permanent non-admin grant")
	out := f.String("out", "", "new bearer token file (never printed)")
	recordPath := f.String("record", "", "registration file (default <out>.record.json)")
	order := f.String("order", "", "optional order/InvId, printable ASCII, up to 64 characters")
	receipt := f.String("receipt", "", "optional receipt, printable ASCII, up to 64 characters")
	pd := f.String("consent-pd", "", "optional personal data consent version")
	ads := f.String("consent-ads", "", "optional advertising consent version")
	policy := f.String("consent-policy", "", "privacy policy version, required with consent")
	consentAt := f.String("consent-at", "", "RFC3339 consent time from order, required with consent")
	source := f.String("consent-source", "order", "consent fact source")
	if err := parse(f, args); err != nil {
		return err
	}
	var consents []registryConsent
	var consentErr error
	f.Visit(func(option *flag.Flag) {
		if option.Name == "consent-pd" || option.Name == "consent-ads" {
			kind := strings.TrimPrefix(option.Name, "consent-")
			version := *pd
			if kind == "ads" {
				version = *ads
			}
			at, err := consentTime(*consentAt, time.Now())
			if err != nil {
				consentErr = err
				return
			}
			c := registryConsent{Kind: kind, Version: version, PolicyVersion: *policy, GivenAt: at, Source: *source}
			if err = c.validate(); err != nil {
				consentErr = err
				return
			}
			consents = append(consents, c)
		}
	})
	if consentErr != nil {
		return consentErr
	}
	if *out == "" || *sections == "" && !*admin {
		return errors.New("--out and --sections required (or --admin for all sections)")
	}
	if *newAuthor && *authorID != "" {
		return errors.New("--new-author and --author-id are mutually exclusive")
	}
	if *admin && *expiry == "" {
		return errors.New("--admin requires --expires: administrator keys cannot be permanent")
	}
	for _, value := range []string{*order, *receipt} {
		if err := checkOrder(value); err != nil {
			return err
		}
	}
	var i ticket.Issuer
	if err := localfiles.ReadJSON(*issuerPath, &i); err != nil {
		return err
	}
	if *registryPath == "" {
		*registryPath = filepath.Join(filepath.Dir(*issuerPath), "registry.json")
	}
	if *recordPath == "" {
		*recordPath = *out + ".record.json"
	}
	// Reject aliases before any output or backup could overwrite private data.
	paths := []string{*issuerPath, *registryPath, *registryPath + ".bak", *registryPath + ".lock", *out, *recordPath}
	seen := map[string]bool{}
	for _, path := range paths {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			absolute = strings.ToLower(absolute)
		}
		if seen[absolute] {
			return errors.New("issuer, registry, backup, lock, token and record paths must differ")
		}
		seen[absolute] = true
	}
	unlock, err := lockRegistry(*registryPath)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRegistry(*registryPath, i.Audience, true)
	if err != nil {
		return err
	}
	var expires int64
	if *expiry != "" {
		at, err := time.Parse(time.RFC3339, *expiry)
		if err != nil {
			return errors.New("invalid --expires (expected RFC3339)")
		}
		expires = at.Unix()
	}
	if *newAuthor {
		*authorID, err = r.newAuthorID()
		if err != nil {
			return err
		}
	} else if *admin && *authorID == "" {
		*authorID = ticket.AdminAuthorID
	}
	changed := false
	if *authorID != "" {
		*user = strings.TrimSpace(*user)
		if err = r.checkNick(*authorID, *user, *admin); err != nil {
			return err
		}
		old, exists := r.Authors[*authorID]
		changed = exists && old.Nick != *user
		if !exists && !*newAuthor {
			fmt.Fprintf(os.Stdout, "Warning: author_id %s is absent from registry; registering an existing/legacy author.\n", *authorID)
		}
	}
	if *order != "" {
		var hashes []string
		for _, k := range r.Keys {
			if k.Order == *order {
				hashes = append(hashes, k.TokenHash)
			}
		}
		if len(hashes) > 0 {
			fmt.Printf("Warning: order %q already has keys: %s\n", *order, strings.Join(hashes, ", "))
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	scopes := strings.Split(*sections, ",")
	if *admin {
		scopes = []string{"*"}
	}
	token, rec, err := ticket.IssueWithAccess(i, *user, *authorID, scopes, *admin, now, expires)
	if err != nil {
		return err
	}
	if err = localfiles.WriteJSON(*recordPath, rec); err != nil {
		return err
	}
	if err = localfiles.WriteNew(*out, []byte(token+"\n")); err != nil {
		return errors.Join(err, os.Remove(*recordPath))
	}
	at := now.Format(time.RFC3339)
	if *authorID != "" {
		r.Authors[*authorID] = registryAuthor{Nick: *user, NickKey: authorname.Key(*user), UpdatedAt: at}
	}
	expiresAt := ""
	if expires != 0 {
		expiresAt = time.Unix(expires, 0).UTC().Format(time.RFC3339)
	}
	r.Keys = append(r.Keys, registryKey{TokenHash: rec.TokenHash, AuthorID: *authorID, Order: *order, Receipt: *receipt,
		IssuedAt: at, ExpiresAt: expiresAt, Sections: scopes, Admin: *admin, Status: "issued", StatusAt: at, Consents: consents})
	if err = r.save(*registryPath); err != nil {
		// Only outputs created by this invocation are removed. Existing paths
		// were protected by O_EXCL and must never be removed on an issue error.
		return errors.Join(fmt.Errorf("write registry: %w", err), os.Remove(*out), os.Remove(*recordPath))
	}
	fmt.Printf("Issued %d-character token to file; registration hash: %s\n", len(token), rec.TokenHash)
	if *authorID != "" {
		fmt.Printf("Author ID: %s\n", *authorID)
	}
	if changed {
		fmt.Printf("Nickname changed: run on the server: keyserver rename-author --author-id %s --name %q\n", *authorID, *user)
	}
	return nil
}
