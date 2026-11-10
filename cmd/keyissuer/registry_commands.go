package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"cthangover/keyserver/internal/authorname"
)

// lookupResult contains metadata only; no bearer, ciphertext or issuer key.
// JSON makes the same lookup usable by both the operator and the Windows GUI.
type lookupResult struct {
	registryKey
	Nick string `json:"nick"`
}

func consentCommand(f *flag.FlagSet, args []string) error {
	path := f.String("registry", "", "offline registry JSON (required)")
	hash := f.String("hash", "", "registration hash; choose hash or order")
	order := f.String("order", "", "all keys of this order")
	kind := f.String("kind", "", "pd or ads (required)")
	give := f.Bool("give", false, "record consent")
	withdraw := f.Bool("withdraw", false, "withdraw active consent")
	version := f.String("version", "", "consent text version for --give")
	policy := f.String("policy", "", "privacy policy version for --give")
	at := f.String("at", "", "RFC3339 fact time; required for --give, defaults to now for --withdraw")
	source := f.String("source", "order", "consent fact source for --give")
	if err := parse(f, args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("--registry required")
	}
	if (*hash == "") == (*order == "") {
		return errors.New("choose exactly one of --hash or --order")
	}
	if *hash != "" && !validRegistryHash(*hash) {
		return errors.New("invalid SHA-512 hash")
	}
	if err := checkOrder(*order); err != nil {
		return err
	}
	if !validConsentKind(*kind) {
		return errors.New("--kind pd|ads required")
	}
	if *give == *withdraw {
		return errors.New("choose exactly one of --give or --withdraw")
	}
	if *withdraw {
		invalid := false
		f.Visit(func(option *flag.Flag) {
			if option.Name == "version" || option.Name == "policy" || option.Name == "source" {
				invalid = true
			}
		})
		if invalid {
			return errors.New("--version, --policy and --source are only valid with --give")
		}
	}
	now := time.Now().UTC()
	if *withdraw && *at == "" {
		*at = now.Format(time.RFC3339Nano)
	}
	normalized, err := consentTime(*at, now)
	if err != nil {
		return err
	}
	c := registryConsent{Kind: *kind, Version: *version, PolicyVersion: *policy, GivenAt: normalized, Source: *source}
	if *give {
		if err = c.validate(); err != nil {
			return err
		}
	}
	unlock, err := lockRegistry(*path)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRegistry(*path, "", false)
	if err != nil {
		return err
	}
	// Validate every selected row before changing any of them.
	type target struct{ key, active int }
	var targets []target
	for n, k := range r.Keys {
		if !(*hash != "" && k.TokenHash == *hash || *order != "" && k.Order == *order) {
			continue
		}
		active := -1
		for i, existing := range k.Consents {
			if existing.Kind == *kind && existing.WithdrawnAt == "" {
				active = i
			}
		}
		if *give && active >= 0 {
			return errors.New("selected key already has active consent of this kind; no entries changed")
		}
		if *withdraw {
			if active < 0 {
				return errors.New("selected key has no active consent of this kind; no entries changed")
			}
			ended := k.Consents[active]
			ended.WithdrawnAt = normalized
			if err = ended.validate(); err != nil {
				return err
			}
		}
		targets = append(targets, target{n, active})
	}
	if len(targets) == 0 {
		return errors.New("no registry entries found")
	}
	for _, t := range targets {
		if *give {
			r.Keys[t.key].Consents = append(r.Keys[t.key].Consents, c)
		} else {
			r.Keys[t.key].Consents[t.active].WithdrawnAt = normalized
		}
	}
	if err = r.save(*path); err != nil {
		return err
	}
	fmt.Printf("Consent entries changed: %d\n", len(targets))
	return nil
}

func registryCommand(f *flag.FlagSet, args []string) error {
	path := f.String("registry", "", "offline registry JSON (required)")
	hash, token, id, nick, order := "", "", "", "", ""
	status, note, add, remove := "", "", "", ""
	switch f.Name() {
	case "lookup":
		f.StringVar(&hash, "hash", "", "registration hash")
		f.StringVar(&token, "token", "", "old bearer token file (never printed)")
		f.StringVar(&id, "author-id", "", "stable author ID")
		f.StringVar(&nick, "nick", "", "nickname, compared by skeleton")
		f.StringVar(&order, "order", "", "order/InvId")
	case "mark":
		f.StringVar(&hash, "hash", "", "registration hash")
		f.StringVar(&status, "status", "", "revoked, refunded or issued")
		f.StringVar(&note, "note", "", "operator note; do not include a nickname or bearer")
	case "reserve":
		f.StringVar(&add, "add", "", "reserve nickname")
		f.StringVar(&remove, "remove", "", "release custom reservation")
	}
	if err := parse(f, args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("--registry required")
	}
	if f.Name() != "lookup" {
		unlock, err := lockRegistry(*path)
		if err != nil {
			return err
		}
		defer unlock()
	}
	r, err := readRegistry(*path, "", false)
	if err != nil {
		return err
	}
	switch f.Name() {
	case "lookup":
		count := 0
		for _, value := range []string{hash, token, id, nick, order} {
			if value != "" {
				count++
			}
		}
		if count != 1 {
			return errors.New("choose exactly one of --token, --hash, --author-id, --nick, --order")
		}
		if token != "" {
			hash, err = registryTokenHash(token)
			if err != nil {
				return err
			}
		}
		if hash != "" && !validRegistryHash(hash) {
			return errors.New("invalid SHA-512 hash")
		}
		matches := []lookupResult{}
		for _, k := range r.Keys {
			a := r.Authors[k.AuthorID]
			if hash != "" && k.TokenHash == hash || id != "" && k.AuthorID == id || nick != "" && a.Nick != "" && authorname.Key(a.Nick) == authorname.Key(nick) || order != "" && k.Order == order {
				matches = append(matches, lookupResult{k, a.Nick})
			}
		}
		if len(matches) == 0 {
			return errors.New("no registry entries found")
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(matches)
	case "mark":
		if !validRegistryHash(hash) || !validRegistryStatus(status) {
			return errors.New("--hash (SHA-512) and --status revoked|refunded|issued required")
		}
		found := false
		for n := range r.Keys {
			if r.Keys[n].TokenHash == hash {
				r.Keys[n].Status = status
				r.Keys[n].StatusAt = time.Now().UTC().Format(time.RFC3339)
				r.Keys[n].Note = note
				found = true
			}
		}
		if !found {
			return errors.New("no registry entries found")
		}
		if err = r.save(*path); err != nil {
			return err
		}
		fmt.Printf("Marked %s: %s\n", hash, status)
		if status != "issued" {
			fmt.Printf("run on the server: keyserver revoke --hash %s\n", hash)
		}
		return nil
	case "reserve":
		if (add == "") == (remove == "") {
			return errors.New("choose exactly one of --add or --remove")
		}
		name := strings.TrimSpace(add)
		if add != "" {
			if authorname.Key(name) == "" {
				return errors.New("reservation must have a nonempty comparison key")
			}
			for _, existing := range r.Reserved {
				if authorname.Key(existing) == authorname.Key(name) {
					return nil
				}
			}
			r.Reserved = append(r.Reserved, name)
		} else {
			kept := []string{}
			for _, existing := range r.Reserved {
				if authorname.Key(existing) != authorname.Key(remove) {
					kept = append(kept, existing)
				}
			}
			r.Reserved = kept
		}
		if err = r.save(*path); err != nil {
			return err
		}
		fmt.Println("Custom reservations updated (built-in reservations remain).")
	}
	return nil
}
