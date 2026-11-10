package api

import (
	"io"
	"math"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Slow and unstable networks are normal operation. Transfers are therefore never
// cut for being slow: a connection is closed only after stallTimeout without any
// progress, and the client resumes from its offset. Slots are bounded per client
// IP, key and author instead, so a few slow sources cannot occupy a whole pool.

// stallTimeout is how long a transfer may make no progress at all.
const stallTimeout = 2 * time.Minute

// retryAfterBusy tells clients when a refused transfer is worth retrying.
const retryAfterBusy = "10"

// keyRequestsPerMinute bounds catalog and publishing requests of one valid key.
// Every catalog answer mints fresh download grants, so an unbounded key could
// keep the database busy; a client that refreshes even several times a minute
// stays far below. Exceeding it is answered with 429, never with an IP ban.
const keyRequestsPerMinute = 60

// windowLimiter counts events per key in fixed windows. Its keys are hashes of
// registered tokens, so the map is bounded by the registry; expired windows are
// dropped once the map grows.
type windowLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]windowEntry
}

type windowEntry struct {
	start time.Time
	count int
}

func newWindowLimiter(max int, window time.Duration) *windowLimiter {
	return &windowLimiter{max: max, window: window, entries: map[string]windowEntry{}}
}

// allow counts one event and reports whether it fits, or else how long until
// the current window ends.
func (l *windowLimiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, found := l.entries[key]
	if !found || !now.Before(entry.start.Add(l.window)) {
		if len(l.entries) >= 4096 {
			for k, e := range l.entries {
				if !now.Before(e.start.Add(l.window)) {
					delete(l.entries, k)
				}
			}
		}
		entry = windowEntry{start: now}
	}
	if entry.count >= l.max {
		return false, entry.start.Add(l.window).Sub(now)
	}
	entry.count++
	l.entries[key] = entry
	return true, 0
}

// withinKeyBudget applies keyRequestsPerMinute to a valid key and answers 429
// with Retry-After when the budget is spent.
func (h *Handler) withinKeyBudget(w http.ResponseWriter, tokenHash string, now time.Time) bool {
	ok, wait := h.requestsByKey.allow(tokenHash, now)
	if !ok {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(wait.Seconds())), 10))
		respond(w, 429, map[string]any{"error": "key_rate_limit"})
	}
	return ok
}

// keyedLimiter bounds concurrent work per key (client IP, ticket, author).
type keyedLimiter struct {
	mu     sync.Mutex
	max    int
	counts map[string]int
}

func newKeyedLimiter(max int) *keyedLimiter {
	return &keyedLimiter{max: max, counts: map[string]int{}}
}

// acquire returns a release function, or nil when the key is at its limit.
func (l *keyedLimiter) acquire(key string) func() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[key] >= l.max {
		return nil
	}
	l.counts[key]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.counts[key]--
		if l.counts[key] == 0 {
			delete(l.counts, key)
		}
	}
}

// stallWriter moves the write deadline after every accepted chunk. It exposes
// only Write, so io.Copy cannot bypass it through ReaderFrom. A download taken
// over by a newer request stops writing; transfer is nil for other writers.
type stallWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	transfer   *exclusiveTransfer
}

func (w stallWriter) Write(p []byte) (int, error) {
	if w.transfer != nil && w.transfer.stopped.Load() {
		return 0, errTakenOver
	}
	_ = w.controller.SetWriteDeadline(time.Now().Add(stallTimeout))
	return w.ResponseWriter.Write(p)
}

func (w stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// exclusiveTransfers lets one request at a time own a key: the writer of an
// upload session, or the single download of a ticket. After a connection breaks
// the client reconnects at once, while the server may still wait on the dead
// socket; the new request then takes over immediately instead of being refused
// until the old one times out.
type exclusiveTransfers struct {
	mu     sync.Mutex
	active map[string]*exclusiveTransfer
}

type exclusiveTransfer struct {
	owner      *exclusiveTransfers
	id         string
	controller *http.ResponseController
	stopped    atomic.Bool
	done       chan struct{}
}

func newExclusiveTransfers() *exclusiveTransfers {
	return &exclusiveTransfers{active: map[string]*exclusiveTransfer{}}
}

// take stops the previous holder of the key (its blocked read or write fails,
// it keeps what it saved and exits), then registers this request. It returns
// nil only if the previous holder does not exit within a few seconds.
func (u *exclusiveTransfers) take(id string, controller *http.ResponseController) *exclusiveTransfer {
	for range 3 {
		u.mu.Lock()
		old := u.active[id]
		if old == nil {
			t := &exclusiveTransfer{owner: u, id: id, controller: controller, done: make(chan struct{})}
			u.active[id] = t
			u.mu.Unlock()
			return t
		}
		u.mu.Unlock()
		old.stopped.Store(true)
		_ = old.controller.SetReadDeadline(time.Now())
		_ = old.controller.SetWriteDeadline(time.Now())
		select {
		case <-old.done:
		case <-time.After(5 * time.Second):
			return nil
		}
	}
	return nil
}

func (t *exclusiveTransfer) release() {
	t.owner.mu.Lock()
	if t.owner.active[t.id] == t {
		delete(t.owner.active, t.id)
	}
	t.owner.mu.Unlock()
	close(t.done)
}

// reader moves the read deadline while bytes arrive, until the transfer is
// taken over by a newer request.
func (t *exclusiveTransfer) reader(body io.Reader) io.Reader {
	return stallReader{body, t}
}

type stallReader struct {
	io.Reader
	transfer *exclusiveTransfer
}

func (r stallReader) Read(p []byte) (int, error) {
	if r.transfer.stopped.Load() {
		return 0, errTakenOver
	}
	_ = r.transfer.controller.SetReadDeadline(time.Now().Add(stallTimeout))
	return r.Reader.Read(p)
}

var errTakenOver = errorString("taken over by a newer request")

type errorString string

func (e errorString) Error() string { return string(e) }
