package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A client that abandoned a download (paused, network drop) may leave its
// response open. The next request for the same key takes over instead of being
// refused with 429 until the stall timeout.
func TestSecondDownloadOfTheSameKeyTakesOver(t *testing.T) {
	h, token, _ := fixture(t)
	h.InsecureLocalHTTP = true
	link := downloadPath(t, assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 1))
	server := httptest.NewServer(h)
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	first, err := client.Get(server.URL + link)
	if err != nil {
		t.Fatal(err)
	}
	if first.StatusCode != 200 {
		t.Fatal(first.StatusCode)
	}
	started := time.Now()
	second, err := client.Get(server.URL + link)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(second.Body)
	second.Body.Close()
	if err != nil || second.StatusCode != 200 || string(body) != archiveBytes || time.Since(started) > 5*time.Second {
		t.Fatal(second.StatusCode, err, len(body), time.Since(started))
	}
	first.Body.Close()
}
