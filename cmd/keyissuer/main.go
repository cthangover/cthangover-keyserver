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
	"strings"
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
		return errors.New("offline commands: init, issue (use <command> -h)")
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
		issuerPath := f.String("issuer", "keys/issuer.json", "offline issuer configuration")
		user := f.String("user", "", "user nickname (stored encrypted)")
		sections := f.String("sections", "", "comma-separated allowed catalog section IDs")
		expiry := f.String("expires", "", "RFC3339 expiry; omit for a permanent grant")
		out := f.String("out", "", "new bearer token file (never printed to logs)")
		recordPath := f.String("record", "", "detached signed registration file (default <out>.record.json)")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		if *out == "" || *sections == "" {
			return errors.New("--out and --sections required")
		}
		var i ticket.Issuer
		if err := localfiles.ReadJSON(*issuerPath, &i); err != nil {
			return err
		}
		var expires int64
		if *expiry != "" {
			t, err := time.Parse(time.RFC3339, *expiry)
			if err != nil {
				return errors.New("invalid --expires (expected RFC3339)")
			}
			expires = t.Unix()
		}
		token, r, err := ticket.Issue(i, *user, strings.Split(*sections, ","), time.Now(), expires)
		if err != nil {
			return err
		}
		if *recordPath == "" {
			*recordPath = *out + ".record.json"
		}
		if filepath.Clean(*out) == filepath.Clean(*recordPath) {
			return errors.New("token and record paths must differ")
		}
		// Creating the record first is safe: it does not contain the bearer. If
		// token output fails, the orphan record cannot be used for authentication.
		if err = localfiles.WriteJSON(*recordPath, r); err != nil {
			return err
		}
		if err = localfiles.WriteNew(*out, []byte(token+"\n")); err != nil {
			return err
		}
		fmt.Printf("Issued %d-character token to file; registration hash: %s\n", len(token), r.TokenHash)
		return nil
	default:
		return errors.New("unknown offline command (use init or issue)")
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
