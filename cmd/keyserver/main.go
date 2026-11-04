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
	"strings"
	"syscall"
	"time"

	"cthangover/keyserver/internal/api"
	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/localfiles"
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
		return errors.New("commands: import, import-catalog, revoke, unban, serve (use <command> -h)")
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
		ipText := f.String("ip", "", "single canonical client IP to unblock locally")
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
		return st.Unban(context.Background(), ip.Unmap().String())
	case "serve":
		db := f.String("db", "data/keys.db", "SQLite registry")
		keyFiles := f.String("keys", "keys/server.json", "comma-separated server key files (old and new during rotation)")
		addr := f.String("listen", "127.0.0.1:8080", "listen address")
		publicBase := f.String("public-base-url", "", "public HTTPS origin for temporary download URLs (never inferred from Host)")
		filesPath := f.String("files-root", "private/archives", "private archive root, outside any public document root")
		cert := f.String("tls-cert", "", "TLS certificate PEM")
		private := f.String("tls-key", "", "TLS private key PEM")
		proxyText := f.String("trusted-proxies", "", "comma-separated CIDRs allowed to overwrite X-Real-IP and X-Forwarded-Proto")
		insecure := f.Bool("insecure-local-http", false, "development only: allow plaintext loopback checks")
		if err := parse(f, args[1:]); err != nil {
			return err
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
		handler.PublicBase = strings.TrimSuffix(*publicBase, "/")
		handler.Files = fileRoot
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
		log.Printf("listening on %s (GET /v1/catalog and temporary downloads)", *addr)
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
				cancel()
				if err != nil {
					log.Print("database cleanup failed")
				}
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				return server.Shutdown(shutdown)
			}
		}
	default:
		return errors.New("unknown command (use import, import-catalog, revoke, unban, serve)")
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
