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
	"sync"
	"time"

	"cthangover/keyserver/internal/catalog"
	"cthangover/keyserver/internal/store"
	"cthangover/keyserver/internal/ticket"
)

// Handler applies one security policy to both endpoints. The request context
// bounds database work, while download writes have their own grant deadline.
// Concurrency limits are process-local; IP bans and revocations live in SQLite.
type Handler struct {
	Store             *store.Store
	Keys              map[string]ticket.Server
	TrustedProxies    []netip.Prefix
	InsecureLocalHTTP bool
	Now               func() time.Time
	slots             chan struct{}
	PublicBase        string
	Files             *os.Root
	LinkTTL           time.Duration
	downloadSlots     chan struct{}
	downloadMu        sync.Mutex
	downloadsByIP     map[string]int
}

func New(s *store.Store, keys []ticket.Server, proxies []netip.Prefix, insecure bool) *Handler {
	k := make(map[string]ticket.Server, len(keys))
	for _, v := range keys {
		k[v.KeyID] = v
	}
	return &Handler{Store: s, Keys: k, TrustedProxies: proxies, InsecureLocalHTTP: insecure, Now: time.Now, slots: make(chan struct{}, 64), PublicBase: "https://example.invalid", LinkTTL: 2 * time.Hour, downloadSlots: make(chan struct{}, 32), downloadsByIP: map[string]int{}}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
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
	isDownload := strings.HasPrefix(r.URL.Path, "/v1/download/")
	if !isDownload {
		_ = http.NewResponseController(w).SetWriteDeadline(now.Add(15 * time.Second))
	}
	var allowed bool
	var until time.Time
	var err error
	if isDownload {
		var blocked bool
		until, blocked, err = h.Store.Ban(ctx, ip.String(), now)
		allowed = !blocked
	} else {
		allowed, until, err = h.Store.Allow(ctx, ip.String(), now)
	}
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(until.Sub(now).Seconds())), 10))
		respond(w, 429, map[string]any{"error": "ip_blocked", "blocked_until": until.UTC().Format(time.RFC3339)})
		return
	}
	if r.URL.Path != "/v1/catalog" && !isDownload {
		respond(w, 404, map[string]any{"error": "not_found"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respond(w, 405, map[string]any{"error": "method_not_allowed"})
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, 400, map[string]any{"error": "query_parameters_not_allowed"})
		return
	}
	if isDownload {
		h.serveDownload(w, r, ctx, ip.String(), now)
		return
	}
	// One key per request, in a header, never a URL parameter or request body.
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		respond(w, 200, catalog.Empty())
		return
	}
	raw, err := ticket.Decode(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil {
		respond(w, 200, catalog.Empty())
		return
	}
	record, found, err := h.Store.Record(ctx, ticket.Hash(raw))
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if !found {
		respond(w, 200, catalog.Empty())
		return
	}
	key, found := h.Keys[record.KeyID]
	if !found {
		respond(w, 200, catalog.Empty())
		return
	}
	claims, err := ticket.Open(key, record, raw, now)
	if err != nil {
		respond(w, 200, catalog.Empty())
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

func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, ctx context.Context, ip string, now time.Time) {
	select {
	case h.downloadSlots <- struct{}{}:
		defer func() { <-h.downloadSlots }()
	default:
		respond(w, 503, map[string]any{"error": "busy"})
		return
	}
	h.downloadMu.Lock()
	if h.downloadsByIP[ip] >= 4 {
		h.downloadMu.Unlock()
		respond(w, 429, map[string]any{"error": "download_concurrency_limit"})
		return
	}
	h.downloadsByIP[ip]++
	h.downloadMu.Unlock()
	defer func() {
		h.downloadMu.Lock()
		h.downloadsByIP[ip]--
		if h.downloadsByIP[ip] == 0 {
			delete(h.downloadsByIP, ip)
		}
		h.downloadMu.Unlock()
	}()
	d, found, err := h.Store.Download(ctx, strings.TrimPrefix(r.URL.Path, "/v1/download/"), now)
	if err != nil {
		respond(w, 503, map[string]any{"error": "unavailable"})
		return
	}
	if !found || h.Files == nil {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
	key, ok := h.Keys[d.Record.KeyID]
	if !ok || ticket.CheckRecord(key, d.Record) != nil {
		respond(w, 404, map[string]any{"error": "download_unavailable"})
		return
	}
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
	// The link is checked before every GET/Range request. Even an already
	// running transfer cannot continue writing beyond this link's deadline.
	_ = http.NewResponseController(w).SetWriteDeadline(d.Expires)
	http.ServeContent(privateDownloadResponse{w}, r, d.File.Name, stat.ModTime(), f)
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
