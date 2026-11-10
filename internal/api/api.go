package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/repository"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

// Handler applies one security policy to every endpoint. The request context
// bounds database work, while download writes have their own grant deadline.
// Concurrency limits are process-local; IP bans and revocations live in SQLite.
//
// Only refused requests (no or unknown key, unknown link, session or route)
// count toward the IP ban: reconnects and retries of a valid key are normal
// operation and must never lock out everyone behind the same NAT. A valid key
// instead has its own request budget, answered with 429 and Retry-After.
type Handler struct {
	Store                *store.Store
	Keys                 map[string]ticket.Server
	TrustedProxies       []netip.Prefix
	InsecureLocalHTTP    bool
	AuthorConsentVersion string
	AuthorConsentURL     string
	Now                  func() time.Time
	slots                chan struct{}
	PublicBase           string
	Files                *os.Root
	Repository           *repository.Repository
	LinkTTL              time.Duration
	uploadSlots          chan struct{}
	downloadSlots        chan struct{}
	downloadsByIP        *keyedLimiter
	uploadsByAuthor      *keyedLimiter
	downloadOwners       *exclusiveTransfers
	uploadOwners         *exclusiveTransfers
	requestsByKey        *windowLimiter
}

func New(s *store.Store, keys []ticket.Server, proxies []netip.Prefix, insecure bool) *Handler {
	k := make(map[string]ticket.Server, len(keys))
	for _, v := range keys {
		k[v.KeyID] = v
	}
	return &Handler{Store: s, Keys: k, TrustedProxies: proxies, InsecureLocalHTTP: insecure, Now: time.Now, slots: make(chan struct{}, 64), uploadSlots: make(chan struct{}, 32), PublicBase: "https://example.invalid", LinkTTL: 2 * time.Hour,
		// Downloads have their own pool: a long transfer never blocks catalog
		// requests. Per-IP and per-key bounds keep one source from holding it:
		// at most four downloads per IP, and one per key, where a newer request
		// for the key takes over from an abandoned one.
		downloadSlots: make(chan struct{}, 256), downloadsByIP: newKeyedLimiter(4), uploadsByAuthor: newKeyedLimiter(2), downloadOwners: newExclusiveTransfers(), uploadOwners: newExclusiveTransfers(),
		requestsByKey: newWindowLimiter(keyRequestsPerMinute, time.Minute)}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	isDownload := strings.HasPrefix(r.URL.Path, "/v1/download/")
	// Long transfers have their own pools and never block catalog requests.
	slots := h.slots
	if isDownload {
		slots = h.downloadSlots
	} else if isUploadSession(r.URL.Path) {
		slots = h.uploadSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.Header().Set("Retry-After", retryAfterBusy)
		respond(w, 503, map[string]any{"error": "busy"})
		return
	}
	ip, trusted, ok := h.clientIP(r)
	if !ok {
		respond(w, 400, map[string]any{"error": "invalid_peer"})
		return
	}
	// Loopback plaintext is an explicit test/development option. Production may
	// use direct TLS or an explicitly trusted proxy that overwrites this header.
	if r.TLS == nil && !(trusted && r.Header.Get("X-Forwarded-Proto") == "https") && !(h.InsecureLocalHTTP && ip.IsLoopback()) {
		respond(w, 400, map[string]any{"error": "https_required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := h.Now()
	// Transfers manage their own deadlines.
	if !isDownload && !isUploadSession(r.URL.Path) {
		_ = http.NewResponseController(w).SetWriteDeadline(now.Add(15 * time.Second))
	}
	// A ban is checked for every request; only refusals below are counted.
	source := store.LimitKey(ip)
	until, blocked, err := h.Store.Ban(ctx, source, now)
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if blocked {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(until.Sub(now).Seconds())), 10))
		respond(w, 429, map[string]any{"error": "ip_blocked", "blocked_until": until.UTC().Format(time.RFC3339)})
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		h.refuse(w, ctx, source, now, 400, "query_parameters_not_allowed")
		return
	}
	if r.URL.Path == "/v1/uploads" || isUploadSession(r.URL.Path) {
		h.serveUploads(w, r, ctx, source, now)
		return
	}
	isPublishing := r.URL.Path == "/v1/publishing" || r.URL.Path == "/v1/sections" || r.URL.Path == "/v1/author-consent"
	if r.URL.Path != "/v1/catalog" && !isDownload && !isPublishing {
		h.refuse(w, ctx, source, now, 404, "not_found")
		return
	}
	method := http.MethodGet
	if r.URL.Path == "/v1/sections" || r.URL.Path == "/v1/author-consent" {
		method = http.MethodPost
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		h.refuse(w, ctx, source, now, 405, "method_not_allowed")
		return
	}
	if isPublishing {
		h.servePublishing(w, r, ctx, source, now)
		return
	}
	if isDownload {
		h.serveDownload(w, r, ctx, source, now)
		return
	}
	// One key per request, in a header, never a URL parameter or request body.
	// Every refusal answers with the same empty catalog and is counted.
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		h.refuseCatalog(w, ctx, source, now)
		return
	}
	raw, err := ticket.Decode(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil {
		h.refuseCatalog(w, ctx, source, now)
		return
	}
	record, found, err := h.Store.Record(ctx, ticket.Hash(raw))
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if !found {
		h.refuseCatalog(w, ctx, source, now)
		return
	}
	key, found := h.Keys[record.KeyID]
	if !found {
		h.refuseCatalog(w, ctx, source, now)
		return
	}
	claims, err := ticket.Open(key, record, raw, now)
	if err != nil {
		h.refuseCatalog(w, ctx, source, now)
		return
	}
	if !h.withinKeyBudget(w, record.TokenHash, now) {
		return
	}
	expires := now.Add(h.LinkTTL)
	if claims.ExpiresAt != 0 && time.Unix(claims.ExpiresAt, 0).Before(expires) {
		expires = time.Unix(claims.ExpiresAt, 0)
	}
	result, err := h.Store.PersonalCatalog(ctx, claims.Sections, record.TokenHash, expires, h.PublicBase)
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	respond(w, 200, result)

}

func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, ctx context.Context, source string, now time.Time) {
	release := h.downloadsByIP.acquire(source)
	if release == nil {
		w.Header().Set("Retry-After", retryAfterBusy)
		respond(w, 429, map[string]any{"error": "download_concurrency_limit"})
		return
	}
	defer release()
	d, found, err := h.Store.Download(ctx, strings.TrimPrefix(r.URL.Path, "/v1/download/"), now)
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if !found {
		// Valid links are not counted, so Range retries never ban a player.
		h.refuse(w, ctx, source, now, 404, "download_unavailable")
		return
	}
	if h.Files == nil {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
	key, ok := h.Keys[d.Record.KeyID]
	if !ok || ticket.CheckRecord(key, d.Record) != nil {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
	controller := http.NewResponseController(w)
	transfer := h.downloadOwners.take(d.Record.TokenHash, controller)
	if transfer == nil {
		w.Header().Set("Retry-After", retryAfterBusy)
		respond(w, 429, map[string]any{"error": "download_concurrency_limit"})
		return
	}
	defer transfer.release()
	f, err := h.Files.Open(d.File.Path)
	if err != nil {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() != d.File.Size {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": d.File.Name}))
	w.Header().Set("ETag", `"`+d.File.SHA256+`"`)
	// The link, revocation and signature are checked when each GET/Range
	// starts. A started response then runs as long as it makes progress, even
	// past the link's expiry: slow networks are normal operation. Only a stalled
	// connection is closed; the client resumes with Range and If-Range (ETag).
	_ = controller.SetWriteDeadline(time.Now().Add(stallTimeout))
	http.ServeContent(privateDownloadResponse{stallWriter{w, controller, transfer}}, r, d.File.Name, stat.ModTime(), f)
}

// refuseCatalog counts a catalog request without a usable key. The answer is
// the same empty catalog as for a key without sections, unless the source is
// now banned.
func (h *Handler) refuseCatalog(w http.ResponseWriter, ctx context.Context, source string, now time.Time) {
	if h.countRefusal(w, ctx, source, now) {
		respond(w, 200, catalog.Empty())
	}
}

// ServeContent removes Cache-Control on errors (including invalid Range).
// Reapply our secrecy policy at the point headers are actually committed,
// so downstream caches cannot retain responses at bearer download URLs.
type privateDownloadResponse struct{ http.ResponseWriter }

func (w privateDownloadResponse) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.ResponseWriter.WriteHeader(status)
}

func (w privateDownloadResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (h *Handler) clientIP(r *http.Request) (netip.Addr, bool, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false, false
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || peer.Zone() != "" {
		return netip.Addr{}, false, false
	}
	peer = peer.Unmap()
	for _, p := range h.TrustedProxies {
		if p.Contains(peer) {
			values := r.Header.Values("X-Real-IP")
			if len(values) != 1 {
				return netip.Addr{}, true, false
			}
			ip, err := netip.ParseAddr(values[0])
			return ip.Unmap(), true, err == nil && ip.Zone() == ""
		}
	}
	return peer, false, true
}

func respond(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func HTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 0, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		// No classical-only fallback for direct TLS. Certificate authentication
		// still depends on the deployed certificate and its trust chain.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
}
