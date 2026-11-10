package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const archiveBytes = "test archive bytes"
const sampleSource = `{"sections":[{"id":"story","mods":[{"id":"novel","version":"1.0.0","downloads":[{"version":"1.0.0","file_ids":["archive1"]}]}],"collections":[{"id":"story_game"}]},{"id":"secret","mods":[{"id":"hidden_mod","name":"HIDDEN_SECRET"}],"collections":[{"id":"hidden_game"}]}],"files":[{"id":"archive1","path":"novel.7z","name":"novel.7z","sha256":"%s"}]}`

func fixture(t *testing.T) (*Handler, string, ticket.Record) {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	i, key, err := ticket.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, r, err := ticket.Issue(i, "alice", []string{"story"}, now, now.Add(4*time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "novel.7z"), []byte(archiveBytes), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(archiveBytes))
	bundle, err := catalog.Parse([]byte(fmt.Sprintf(sampleSource, hex.EncodeToString(sum[:]))))
	if err != nil {
		t.Fatal(err)
	}
	if err = catalog.VerifyFiles(dir, &bundle); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	h := New(s, []ticket.Server{key}, nil, false)
	h.Files = root
	h.PublicBase = "https://example.test"
	h.Now = func() time.Time { return now }
	return h, token, r
}
func request(h *Handler, method, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://example.test"+path, nil)
	r.RemoteAddr = "192.0.2.1:1234"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func assertCatalog(t *testing.T, w *httptest.ResponseRecorder, mods, collections int) catalog.Catalog {
	t.Helper()
	var c catalog.Catalog
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || c.Meta.Version != 1 || c.Mods == nil || c.Collections == nil || len(c.Mods) != mods || len(c.Collections) != collections {
		t.Fatalf("catalog: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatal("missing cache control")
	}
	return c
}
func downloadPath(t *testing.T, c catalog.Catalog) string {
	t.Helper()
	var m struct {
		Downloads []struct {
			URLs []string `json:"urls"`
		} `json:"downloads"`
	}
	if err := json.Unmarshal(c.Mods[0], &m); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(m.Downloads[0].URLs[0])
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "example.test" || u.Scheme != "https" {
		t.Fatal("wrong origin")
	}
	return u.Path
}
func TestFilteredCatalogAndRevocation(t *testing.T) {
	h, token, r := fixture(t)
	w := request(h, "GET", "/v1/catalog", token)
	c := assertCatalog(t, w, 1, 1)
	for _, hidden := range []string{"HIDDEN_SECRET", "hidden_game", "alice", "issued_at", "signing_public", "decryption_seed", "file_ids", "archive1", "path"} {
		if strings.Contains(w.Body.String(), hidden) {
			t.Fatalf("leaked: %s", hidden)
		}
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", "bad"), 0, 0)
	assertCatalog(t, request(h, "GET", "/v1/catalog", ""), 0, 0)
	link := downloadPath(t, c)
	if err := h.Store.Revoke(context.Background(), r.TokenHash, h.Now()); err != nil {
		t.Fatal(err)
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 0, 0)
	if request(h, "GET", link, "").Code != 404 {
		t.Fatal("revoked download works")
	}
}

func TestFutureReleaseAndOtherUsersLinks(t *testing.T) {
	h, firstToken, firstRecord := fixture(t)
	firstLink := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", firstToken), 1, 1))
	i, key, err := ticket.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	secondToken, record, err := ticket.Issue(i, "bob", []string{"story"}, h.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	h.Keys[key.KeyID] = key
	if err = h.Store.Import(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	secondLink := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", secondToken), 1, 1))
	if secondLink == firstLink {
		t.Fatal("users share a grant")
	}
	if err = h.Store.Revoke(context.Background(), firstRecord.TokenHash, h.Now()); err != nil {
		t.Fatal(err)
	}
	if request(h, "GET", firstLink, "").Code != 404 || request(h, "GET", secondLink, "").Code != 200 {
		t.Fatal("revocation crossed users")
	}
	sum := sha256.Sum256([]byte(archiveBytes))
	source := fmt.Sprintf(sampleSource, hex.EncodeToString(sum[:]))
	source = strings.Replace(source, `"version":"1.0.0"`, `"version":"2.0.0"`, 1)
	bundle, err := catalog.Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	bundle.Files[0].Size = int64(len(archiveBytes))
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	w := request(h, "GET", "/v1/catalog", secondToken)
	assertCatalog(t, w, 1, 1)
	if !strings.Contains(w.Body.String(), "2.0.0") {
		t.Fatal("future release requires a new key")
	}
	if request(h, "GET", secondLink, "").Code != 200 {
		t.Fatal("catalog update invalidated an unexpired link")
	}
}
func TestDownloadsRangeRefreshAndExpiry(t *testing.T) {
	h, token, _ := fixture(t)
	link := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	w := request(h, "GET", link, "")
	if w.Code != 200 || w.Body.String() != archiveBytes {
		t.Fatalf("download: %d %s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest("GET", "https://example.test"+link, nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Range", "bytes=5-9")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 206 || w.Body.String() != archiveBytes[5:10] {
		t.Fatal("range failed")
	}
	next := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	if next == link {
		t.Fatal("refresh reused link")
	}
	now := h.Now()
	h.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if request(h, "GET", link, "").Code != 404 {
		t.Fatal("expired URL accepted")
	}
	fresh := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	if request(h, "GET", fresh, "").Code != 200 {
		t.Fatal("fresh URL unusable")
	}
	if request(h, "GET", "/v1/download/"+strings.Repeat("A", 43), "").Code != 404 {
		t.Fatal("unissued URL accepted")
	}
}
func TestLinksDoNotOutliveLicense(t *testing.T) {
	h, token, _ := fixture(t)
	now := h.Now()
	h.Now = func() time.Time { return now.Add(3 * time.Hour) }
	c := assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1)
	expiry, err := time.Parse(time.RFC3339, c.Meta.LinksExpireAt)
	if err != nil {
		t.Fatal(err)
	}
	if expiry.Unix() != now.Add(4*time.Hour).Unix() {
		t.Fatal("link outlives key")
	}
	link := downloadPath(t, c)
	h.Now = func() time.Time { return now.Add(4 * time.Hour) }
	if request(h, "GET", link, "").Code != 404 {
		t.Fatal("expired license download works")
	}
}

func TestDownloadErrorsCannotBeCached(t *testing.T) {
	h, token, _ := fixture(t)
	link := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	for _, byteRange := range []string{"bytes=999999-", "bytes=invalid"} {
		r := httptest.NewRequest("GET", "https://example.test"+link, nil)
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Range", byteRange)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusRequestedRangeNotSatisfiable {
			t.Fatalf("expected 416, got %d", w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store, private" {
			t.Fatal("download error lost the private no-store policy")
		}
	}
}
func TestOnlyGETAndNoQuery(t *testing.T) {
	h, token, _ := fixture(t)
	for _, method := range []string{"POST", "PUT", "DELETE", "HEAD", "OPTIONS"} {
		w := request(h, method, "/v1/catalog", token)
		if w.Code != 405 || w.Header().Get("Allow") != "GET" {
			t.Fatal("method accepted")
		}
	}
	for _, path := range []string{"/v1/catalog?key=secret", "/v1/catalog?sections=secret", "/v1/catalog?"} {
		if request(h, "GET", path, token).Code != 400 {
			t.Fatal("query accepted")
		}
	}
	for _, path := range []string{"/admin", "/issue", "/keys", "/v1/check"} {
		if request(h, "GET", path, token).Code != 404 {
			t.Fatal("route exposed")
		}
	}
}
func TestRateLimitAndSpoofedIP(t *testing.T) {
	h, _, _ := fixture(t)
	for n := 0; n < 101; n++ {
		r := httptest.NewRequest("GET", "https://example.test/v1/catalog", nil)
		r.RemoteAddr = "[::ffff:192.0.2.1]:1234"
		r.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", n))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if n < 100 && w.Code != 200 {
			t.Fatal("premature ban")
		}
		if n == 100 && (w.Code != 429 || w.Header().Get("Retry-After") != "604800") {
			t.Fatal("101st request not blocked")
		}
	}
}
func TestTrustedProxyHTTPS(t *testing.T) {
	h, token, _ := fixture(t)
	h.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	r := httptest.NewRequest("GET", "http://example.test/v1/catalog", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Real-IP", "192.0.2.1")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertCatalog(t, w, 1, 1)
	r.Header.Set("X-Real-IP", "192.0.2.1,198.51.100.1")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal("ambiguous IP accepted")
	}
	r.RemoteAddr = "192.0.2.1:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal("fake proxy TLS accepted")
	}
}
func TestExpiryAndDBFailure(t *testing.T) {
	h, token, _ := fixture(t)
	now := h.Now()
	h.Now = func() time.Time { return now.Add(5 * time.Hour) }
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 0, 0)
	if err := h.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if request(h, "GET", "/v1/catalog", token).Code != 503 {
		t.Fatal("DB error not closed")
	}
}
func TestTLSAndDowngradeRejection(t *testing.T) {
	h, token, _ := fixture(t)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = HTTPServer("", h).TLSConfig
	srv.StartTLS()
	defer srv.Close()
	r, _ := http.NewRequest("GET", srv.URL+"/v1/catalog", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	response, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	b, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 || len(c.Mods) != 1 {
		t.Fatal("TLS request failed")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, CurvePreferences: []tls.CurveID{tls.X25519}}}
	defer tr.CloseIdleConnections()
	legacy := &http.Client{Transport: tr, Timeout: time.Second}
	if result, err := legacy.Get(srv.URL + "/v1/catalog"); err == nil {
		result.Body.Close()
		t.Fatal("classical TLS fallback accepted")
	}
}

func requestFrom(h *Handler, addr, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://example.test"+path, nil)
	r.RemoteAddr = addr
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Retries of a valid key are normal operation: they hit the key's own budget
// (429 without a ban) and never lock out other players behind the same IP.
func TestValidKeyRequestsNeverBanTheirIP(t *testing.T) {
	h, token, _ := fixture(t)
	start := h.Now()
	for n := 0; n < 150; n++ {
		w := request(h, "GET", "/v1/catalog", token)
		if n < keyRequestsPerMinute && w.Code != 200 {
			t.Fatal("valid request refused", n, w.Code, w.Body.String())
		}
		if n >= keyRequestsPerMinute && (w.Code != 429 || !strings.Contains(w.Body.String(), `"key_rate_limit"`) || w.Header().Get("Retry-After") != "60") {
			t.Fatal("key budget not applied", n, w.Code, w.Body.String(), w.Header().Get("Retry-After"))
		}
	}
	if until, blocked, err := h.Store.Ban(context.Background(), "192.0.2.1", start); err != nil || blocked {
		t.Fatal("valid key banned its IP", until, err)
	}
	h.Now = func() time.Time { return start.Add(time.Minute) }
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1)
}

// Every kind of refusal counts, and IPv6 counts per /64: rotating addresses
// inside one subscriber prefix does not escape the ban.
func TestRefusalsBanWholeIPv6Prefix(t *testing.T) {
	h, token, _ := fixture(t)
	paths := []string{"/v1/catalog", "/admin", "/v1/download/" + strings.Repeat("A", 43), "/v1/publishing"}
	for n := 0; n <= 100; n++ {
		addr := fmt.Sprintf("[2001:db8:1:2::%x]:1234", n+1)
		w := requestFrom(h, addr, paths[n%len(paths)], "")
		if (w.Code == 429) != (n == 100) {
			t.Fatal("ban after the wrong refusal", n, w.Code)
		}
	}
	if w := requestFrom(h, "[2001:db8:1:2:ffff::1]:1", "/v1/catalog", token); w.Code != 429 || !strings.Contains(w.Body.String(), `"ip_blocked"`) {
		t.Fatal("prefix not banned", w.Code, w.Body.String())
	}
	assertCatalog(t, requestFrom(h, "[2001:db8:1:3::1]:1", "/v1/catalog", token), 1, 1)
}
