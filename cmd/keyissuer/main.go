// keyissuer is an offline-only utility. It contains no HTTP server.
package main

import (
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/ticket"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Printf("error: %v", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("offline commands: init, issue, lookup, mark, consent, reserve, purge-expired (use <command> -h)")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "init":
		dir := f.String("out", "keys", "new directory for master keys (issuer private key must be kept offline)")
		audience := f.String("audience", "cthangover", "license service identity")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		i, s, err := ticket.Generate(*audience)
		if err != nil {
			return err
		}
		if err = os.Mkdir(*dir, 0700); err != nil {
			return err
		}
		if err = localfiles.WriteJSON(filepath.Join(*dir, "issuer.json"), i); err != nil {
			return err
		}
		if err = localfiles.WriteJSON(filepath.Join(*dir, "server.json"), s); err != nil {
			return err
		}
		fmt.Println("Created issuer.json and server.json. Move issuer.json to offline storage before deployment.")
		return nil
	case "issue":
		return issueCommand(f, args[1:])
	case "lookup", "mark", "reserve":
		return registryCommand(f, args[1:])
	case "consent":
		return consentCommand(f, args[1:])
	case "purge-expired":
		registryPath := f.String("registry", "", "offline registry to purge nicknames and consents withdrawn over 365 days ago")
		dir := f.String("dir", "private", "folder with issued keys (*.token, *.token.record.json, *.token.user.json), searched recursively")
		keyFile := f.String("keys", "keys/server.json", "server keys of the same master pair: they decrypt the expiry stored inside each token")
		graceDays := f.Int("grace-days", int(DefaultPurgeGrace/(24*time.Hour)), "keep a key's files this many days after it expired (renewal, refunds)")
		dryRun := f.Bool("dry-run", false, "only list the keys whose files would be deleted")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		if *graceDays < 0 || int64(*graceDays) > int64((1<<63-1)/(24*time.Hour)) {
			return errors.New("--grace-days must be nonnegative and fit a time.Duration")
		}
		var s ticket.Server
		if err := localfiles.ReadJSON(*keyFile, &s); err != nil {
			return err
		}
		if err := s.Validate(); err != nil {
			return err
		}
		var registry *keyRegistry
		if *registryPath != "" {
			unlock, err := lockRegistry(*registryPath)
			if err != nil {
				return err
			}
			defer unlock()
			registry, err = readRegistry(*registryPath, s.Audience, false)
			if err != nil {
				return err
			}
		}
		now := time.Now()
		r, err := purgeExpired(*dir, s, time.Duration(*graceDays)*24*time.Hour, now, *dryRun, os.Stdout)
		if err != nil {
			return err
		}
		if registry == nil {
			fmt.Println("Note: registry not cleaned; pass --registry to release expired authors' nicknames and purge withdrawn consents.")
		} else {
			changed := registry.purgeNames(time.Duration(*graceDays)*24*time.Hour, now, *dryRun, os.Stdout)
			removed := registry.purgeConsents(now, *dryRun, os.Stdout)
			if (changed || removed > 0) && !*dryRun {
				if err = registry.save(*registryPath); err != nil {
					return err
				}
				// Remove the previous personal data only after the sanitized live
				// registry is committed. A cleanup failure never removes that copy.
				if err = os.Remove(*registryPath + ".bak"); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("registry saved but personal data backup removal failed: %w", err)
				}
			}
		}
		verb := "deleted"
		if *dryRun {
			verb = "to delete"
		}
		fmt.Printf("Expired keys %s: %d; active or in grace: %d; permanent: %d; expiry unknown (kept): %d\n", verb, r.Deleted, r.Active, r.Permanent, r.Unknown)
		return nil
	default:
		return errors.New("unknown offline command (use init, issue, lookup, mark, consent, reserve or purge-expired)")
	}
}
func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return nil
}
