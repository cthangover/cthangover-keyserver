package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cthangover/keyserver/internal/api"
	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/localfiles"
	"cthangover/keyserver/internal/repository"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Printf("error: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("commands: import, import-catalog, assign-author, rename-author, withdraw-author-consent, revoke, unban, serve (use <command> -h)")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "import":
		db := f.String("db", "data/keys.db", "SQLite registry")
		keyFile := f.String("keys", "keys/server.json", "server keys used to verify the registration")
		recordPath := f.String("record", "", "signed registration file from offline issuer")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		var s ticket.Server
		if err := localfiles.ReadJSON(*keyFile, &s); err != nil {
			return err
		}
		if err := s.Validate(); err != nil {
			return err
		}
		var r ticket.Record
		if err := localfiles.ReadJSON(*recordPath, &r); err != nil {
			return err
		}
		if err := ticket.CheckRecord(s, r); err != nil {
			return errors.New("registration signature or key identity invalid")
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = st.Import(context.Background(), r); err != nil {
			return err
		}
		fmt.Println("Registration imported (existing revocations preserved).")
		return nil
	case "import-catalog":
		db := f.String("db", "data/keys.db", "SQLite registry")
		source := f.String("file", "", "owner-supplied section catalog JSON")
		root := f.String("files-root", "private/archives", "private directory containing immutable archive files")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		raw, err := localfiles.ReadBounded(*source, 16<<20)
		if err != nil {
			return err
		}
		entries, err := catalog.Parse(raw)
		if err != nil {
			return err
		}
		if err = catalog.VerifyFiles(*root, &entries); err != nil {
			return err
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = st.ReplaceCatalog(context.Background(), entries); err != nil {
			return err
		}
		fmt.Printf("Imported %d catalog entries into SQLite.\n", len(entries.Entries))
		return nil
	case "assign-author":
		db := f.String("db", "data/keys.db", "SQLite registry")
		id := f.String("id", "", "existing imported mod ID")
		authorID := f.String("author-id", "", "stable identity from the author's issued key")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		return st.AssignAuthor(context.Background(), *id, *authorID)
	case "rename-author":
		db := f.String("db", "data/keys.db", "SQLite registry")
		directory := f.String("storage-root", "private/mods", "section/mod/version directory; stop the storage scanner before running")
		authorID := f.String("author-id", "", "stable identity whose mods should be renamed")
		name := f.String("name", "", "new author nickname")
		dry := f.Bool("dry-run", false, "validate and list mods without changing them")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		mods, err := repository.RenameAuthor(context.Background(), st, *directory, *authorID, *name, *dry)
		if err != nil {
			return err
		}
		if len(mods) == 0 {
			fmt.Printf("No mods owned by author %s; nothing to rename.\n", *authorID)
			return nil
		}
		verb := "Renamed"
		if *dry {
			verb = "Would rename"
		}
		for _, id := range mods {
			fmt.Printf("%s %s: author %s -> %q\n", verb, id, *authorID, strings.TrimSpace(*name))
		}
		return nil
	case "withdraw-author-consent":
		db := f.String("db", "data/keys.db", "SQLite registry; stop the service before running")
		authorID := f.String("author-id", "", "stable identity whose consent is withdrawn")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		if !ticket.ValidSection(*authorID) {
			return errors.New("valid --author-id required")
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = st.WithdrawAuthorConsent(context.Background(), *authorID, time.Now()); err != nil {
			return err
		}
		fmt.Println("Author consent withdrawn. Catalog access and key unchanged; unpublish the author's mods separately.")
		return nil
	case "revoke":
		db := f.String("db", "data/keys.db", "SQLite registry")
		tokenPath := f.String("token-file", "", "file containing the bearer token")
		hash := f.String("hash", "", "registration SHA-512 hash, alternative to --token-file")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		if (*hash == "") == (*tokenPath == "") {
			return errors.New("choose exactly one of --hash or --token-file")
		}
		if *tokenPath != "" {
			b, err := localfiles.ReadBounded(*tokenPath, 2048)
			if err != nil {
				return err
			}
			raw, err := ticket.Decode(strings.TrimSpace(string(b)))
			if err != nil {
				return err
			}
			*hash = ticket.Hash(raw)
		}
		if len(*hash) != 128 {
			return errors.New("invalid hash length")
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = st.Revoke(context.Background(), *hash, time.Now()); err != nil {
			return err
		}
		fmt.Println("Revoked.")
		return nil
	case "unban":
		db := f.String("db", "data/keys.db", "SQLite registry")
		ipText := f.String("ip", "", "client IP to unblock locally (an IPv6 address unblocks its whole /64)")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		ip, err := netip.ParseAddr(*ipText)
		if err != nil || ip.Zone() != "" {
			return errors.New("invalid IP")
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		source := store.LimitKey(ip)
		if err = st.Unban(context.Background(), source); err != nil {
			return err
		}
		fmt.Printf("Unblocked %s.\n", source)
		return nil
	case "serve":
		db := f.String("db", "data/keys.db", "SQLite registry")
		keyFiles := f.String("keys", "keys/server.json", "comma-separated server key files (old and new during rotation)")
		addr := f.String("listen", "127.0.0.1:8080", "listen address")
		publicBase := f.String("public-base-url", "", "public HTTPS origin for temporary download URLs (never inferred from Host)")
		consentVersion := f.String("author-consent-version", "", "required author consent revision; empty disables the requirement")
		consentURL := f.String("author-consent-url", "", "HTTPS page containing the author consent")
		storagePath := f.String("storage-root", "private/mods", "WinSCP section/mod/version directory; empty disables automatic indexing")
		storageInterval := f.Duration("storage-scan-interval", 15*time.Second, "filesystem inventory interval (minimum 1s)")
		filesPath := f.String("files-root", "private/archives", "private archive root, outside any public document root")
		cert := f.String("tls-cert", "", "TLS certificate PEM")
		private := f.String("tls-key", "", "TLS private key PEM")
		proxyText := f.String("trusted-proxies", "", "comma-separated CIDRs allowed to overwrite X-Real-IP and X-Forwarded-Proto")
		insecure := f.Bool("insecure-local-http", false, "development only: allow plaintext loopback checks")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		if *consentVersion != "" {
			consentPage, err := url.Parse(*consentURL)
			if !validConsentVersion(*consentVersion) || err != nil || consentPage.Scheme != "https" || consentPage.Hostname() == "" || consentPage.User != nil {
				return errors.New("author consent requires a valid version and an HTTPS --author-consent-url without credentials")
			}
		}
		if *storageInterval < time.Second {
			return errors.New("--storage-scan-interval must be at least 1s")
		}
		origin, originErr := url.Parse(*publicBase)
		if originErr != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
			return errors.New("--public-base-url must be an HTTPS origin without path, query, or credentials")
		}
		if origin.Scheme != "https" {
			originIP, ipErr := netip.ParseAddr(origin.Hostname())
			if !*insecure || origin.Scheme != "http" || ipErr != nil || !originIP.IsLoopback() {
				return errors.New("public origin must use HTTPS (plain loopback allowed only in development)")
			}
		}
		if (*cert == "") != (*private == "") {
			return errors.New("both TLS files required")
		}
		host, _, err := net.SplitHostPort(*addr)
		if err != nil {
			return err
		}
		bindIP, parseErr := netip.ParseAddr(host)
		if *cert == "" && (parseErr != nil || !bindIP.IsLoopback()) {
			return errors.New("plaintext listener must bind a literal loopback IP; use TLS for public bind")
		}
		var keys []ticket.Server
		seen := map[string]bool{}
		for _, path := range strings.Split(*keyFiles, ",") {
			var s ticket.Server
			if err = localfiles.ReadJSON(path, &s); err != nil {
				return err
			}
			if err = s.Validate(); err != nil {
				return err
			}
			if seen[s.KeyID] {
				return errors.New("duplicate master key ID")
			}
			seen[s.KeyID] = true
			keys = append(keys, s)
		}
		var proxies []netip.Prefix
		if *proxyText != "" {
			for _, text := range strings.Split(*proxyText, ",") {
				p, err := netip.ParsePrefix(text)
				if err != nil {
					return err
				}
				if p.Bits() == 0 {
					return errors.New("trusting every address as a proxy is prohibited")
				}
				proxies = append(proxies, p.Masked())
			}
		}
		if *cert == "" && len(proxies) == 0 && !*insecure {
			return errors.New("configure TLS, a trusted HTTPS proxy, or explicitly enable local development HTTP")
		}
		st, err := store.Open(*db)
		if err != nil {
			return err
		}
		defer st.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err = os.MkdirAll(*filesPath, 0700); err != nil {
			return err
		}
		fileRoot, err := os.OpenRoot(*filesPath)
		if err != nil {
			return err
		}
		defer fileRoot.Close()
		handler := api.New(st, keys, proxies, *insecure)
		handler.AuthorConsentVersion = *consentVersion
		handler.AuthorConsentURL = *consentURL
		handler.PublicBase = strings.TrimSuffix(*publicBase, "/")
		handler.Files = fileRoot
		for _, item := range []struct{ name, path string }{{"database", *db}, {"files-root", *filesPath}, {"storage-root", *storagePath}} {
			if item.path == "" {
				log.Printf("%s: disabled", item.name)
				continue
			}
			absolute, pathErr := filepath.Abs(item.path)
			if pathErr != nil {
				return pathErr
			}
			log.Printf("%s: %q", item.name, absolute)
		}
		if *storagePath != "" {
			repo, repoErr := repository.New(*storagePath, *filesPath, fileRoot, st)
			if repoErr != nil {
				return repoErr
			}
			defer repo.Close()
			handler.Repository = repo
			workerDone := make(chan struct{})
			workerCtx, workerCancel := context.WithCancel(ctx)
			go func() {
				defer close(workerDone)
				inventory := catalogInventoryLog{}
				timer := time.NewTicker(*storageInterval)
				defer timer.Stop()
				for {
					if scanErr := repo.Scan(workerCtx); scanErr != nil && workerCtx.Err() == nil {
						log.Printf("repository scan: %v", scanErr)
					}
					if logErr := inventory.write(workerCtx, st, log.Default()); logErr != nil && workerCtx.Err() == nil {
						log.Printf("catalog inventory: %v", logErr)
					}
					select {
					case <-workerCtx.Done():
						return
					case <-timer.C:
					}
				}
			}()
			defer func() { workerCancel(); <-workerDone }()
			log.Printf("indexing storage %s every %s", *storagePath, *storageInterval)
		} else {
			inventory := catalogInventoryLog{}
			if err = inventory.write(ctx, st, log.Default()); err != nil {
				return err
			}
		}
		server := api.HTTPServer(*addr, handler)
		server.ErrorLog = log.New(os.Stderr, "http: ", log.LstdFlags)
		done := make(chan error, 1)
		go func() {
			if *cert != "" {
				done <- server.ListenAndServeTLS(*cert, *private)
			} else {
				done <- server.ListenAndServe()
			}
		}()
		log.Printf("listening on %s (catalog, downloads and author publishing)", *addr)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case err := <-done:
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				return err
			case <-ticker.C:
				cleanCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err = st.Cleanup(cleanCtx, time.Now())
				if err != nil {
					log.Print("database cleanup failed")
				}
				if err = handler.CleanupUploads(cleanCtx, time.Now()); err != nil {
					log.Printf("upload cleanup failed: %v", err)
				}
				cancel()
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				return server.Shutdown(shutdown)
			}
		}
	default:
		return errors.New("unknown command (use import, import-catalog, assign-author, rename-author, withdraw-author-consent, revoke, unban, serve)")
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

// Consent versions are short, immutable document identifiers, suitable for logs and URLs.
func validConsentVersion(version string) bool {
	if len(version) == 0 || len(version) > 64 {
		return false
	}
	for _, ch := range version {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '_') {
			return false
		}
	}
	return true
}
