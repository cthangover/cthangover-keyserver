package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cthangover/keyserver/internal/store"
)

// brokenBody delivers part of a chunk and then fails like a dropped connection.
type brokenBody struct{ data *strings.Reader }

func (b brokenBody) Read(p []byte) (int, error) {
	if b.data.Len() == 0 {
		return 0, errors.New("connection reset")
	}
	return b.data.Read(p)
}

// A broken request keeps every byte it delivered; the client asks for the
// offset, continues, and a repeated completion returns the same answer.
func TestUploadResumesAfterBrokenConnection(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "story")
	payload := strings.Repeat("0123456789", 100)
	open := openUpload(h, "192.0.2.1:1", token, "story", "resumed", "1", payload, int64(len(payload)))
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	w := uploadCall(h, "192.0.2.1:1", token, "PATCH", session, brokenBody{strings.NewReader(payload[:300])}, 0)
	if state := decodeUpload(t, w); w.Code != 400 || state.Offset != 300 {
		t.Fatal(w.Code, w.Body.String())
	}
	if state := decodeUpload(t, uploadCall(h, "192.0.2.1:1", token, "GET", session, nil, -1)); state.Offset != 300 || state.Size != int64(len(payload)) || state.Complete {
		t.Fatal(state)
	}
	// A client that lost track of the offset is told the right one.
	w = uploadCall(h, "192.0.2.1:1", token, "PATCH", session, strings.NewReader(payload), 0)
	if state := decodeUpload(t, w); w.Code != 409 || state.Offset != 300 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = uploadCall(h, "192.0.2.1:1", token, "POST", session+"/complete", nil, -1); w.Code != 409 || !strings.Contains(w.Body.String(), "upload_incomplete") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = uploadCall(h, "192.0.2.1:1", token, "PATCH", session, strings.NewReader(payload[300:]), 300); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	first := uploadCall(h, "192.0.2.1:1", token, "POST", session+"/complete", nil, -1)
	second := uploadCall(h, "192.0.2.1:1", token, "POST", session+"/complete", nil, -1)
	if first.Code != 201 || second.Code != 201 || strings.TrimSpace(first.Body.String()) != strings.TrimSpace(second.Body.String()) {
		t.Fatal(first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	catalog := assertCatalog(t, request(h, "GET", "/v1/catalog", reader), 1, 0)
	if !strings.Contains(string(catalog.Mods[0]), `"downloads":[{`) || strings.Count(string(catalog.Mods[0]), `"version":"1"`) != 2 {
		t.Fatal("repeated completion published twice", string(catalog.Mods[0]))
	}
	if got := request(h, "GET", downloadPath(t, catalog), ""); got.Body.String() != payload {
		t.Fatal("download differs from the resumed upload")
	}
}

// Opening the same release again (after a game restart) resumes the session.
func TestUploadSessionIsResumedByReopening(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	open := openUpload(h, "192.0.2.1:1", token, "story", "again", "1", "abcdef", 6)
	state := decodeUpload(t, open)
	uploadCall(h, "192.0.2.1:1", token, "PATCH", "/v1/uploads/"+state.UploadID, strings.NewReader("abc"), 0)
	reopened := decodeUpload(t, openUpload(h, "192.0.2.1:1", token, "story", "again", "1", "abcdef", 6))
	if reopened.UploadID != state.UploadID || reopened.Offset != 3 {
		t.Fatal(state, reopened)
	}
	// Another author never sees the session.
	other, _ := publishingToken(t, h, issuer, "Other", "author-002", "story")
	if w := uploadCall(h, "192.0.2.1:1", other, "GET", "/v1/uploads/"+state.UploadID, nil, -1); w.Code != 404 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// Abandoned sessions never block new ones: the least recently active is dropped.
func TestUploadSessionsPerAuthorAreBounded(t *testing.T) {
	h, issuer, dir := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	var first string
	for n := 0; n <= store.MaxUploadsPerAuthor; n++ {
		w := openUpload(h, fmt.Sprintf("192.0.2.%d:1", n+1), token, "story", fmt.Sprintf("mod%d", n), "1", "x", 1)
		if w.Code != 201 {
			t.Fatal(n, w.Code, w.Body.String())
		}
		if n == 0 {
			first = decodeUpload(t, w).UploadID
		}
		h.Now = func() time.Time { return time.Now().Add(time.Duration(n+1) * time.Second) }
	}
	if w := uploadCall(h, "192.0.2.99:1", token, "GET", "/v1/uploads/"+first, nil, -1); w.Code != 404 {
		t.Fatal(w.Code, w.Body.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "uploads", "*.archive"))
	if len(files) != store.MaxUploadsPerAuthor {
		t.Fatal(files)
	}
}

// A request still waiting on a dead connection does not lock the session: the
// client's next request takes over at once and the old one keeps its bytes.
func TestUploadTakeoverFromStalledConnection(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	h.InsecureLocalHTTP = true
	token, _ := publishingToken(t, h, issuer, "Author", "author-001", "story")
	server := httptest.NewServer(h)
	defer server.Close()
	call := func(method, path string, body io.Reader, offset int64) (*http.Response, uploadState) {
		r, err := http.NewRequest(method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if offset >= 0 {
			r.Header.Set("Upload-Offset", fmt.Sprint(offset))
		}
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			return nil, uploadState{}
		}
		defer response.Body.Close()
		var state uploadState
		raw, _ := io.ReadAll(response.Body)
		_ = json.Unmarshal(raw, &state)
		return response, state
	}
	open := openUpload(h, "127.0.0.1:1", token, "story", "stalled", "1", "abcdef", 6)
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	stalled, feed := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call("PATCH", session, stalled, 0)
	}()
	if _, err := feed.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		_, state := call("GET", session, nil, -1)
		if state.Offset == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stalled request did not store its bytes", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	started := time.Now()
	response, state := call("PATCH", session, strings.NewReader("def"), 3)
	if response == nil || response.StatusCode != 200 || state.Offset != 6 || time.Since(started) > 5*time.Second {
		t.Fatal(response, state)
	}
	feed.Close()
	<-done
	if response, _ = call("POST", session+"/complete", nil, -1); response == nil || response.StatusCode != 201 {
		t.Fatal(response)
	}
	if _, err := os.Stat(filepath.Join(h.Files.Name(), "uploads")); err != nil {
		t.Fatal(err)
	}
}
