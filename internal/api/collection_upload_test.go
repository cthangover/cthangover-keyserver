package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"cthangover/keyserver/internal/catalog"
)

func collectionUpload(t *testing.T, h *Handler, token, id, version string) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	document := map[string]any{"id": id, "version": version, "name": "Game", "kind": "Game", "cover": "cover.png", "mechanics": []any{map[string]any{"id": "world", "mods": []string{"editor>=0.1.0"}}}}
	raw, _ := json.Marshal(document)
	var buffer bytes.Buffer
	z := zip.NewWriter(&buffer)
	contents := map[string][]byte{"collection.json": raw, "cover.png": {1, 2, 3}, "locale/en.properties": []byte("name=Game\n")}
	for _, name := range []string{"collection.json", "cover.png", "locale/en.properties"} {
		data := contents[name]
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	payload := buffer.Bytes()
	sum := sha256.Sum256(payload)
	document["downloads"] = []any{map[string]any{"version": version, "archive_sha256": hex.EncodeToString(sum[:]), "install_sha256": strings.Repeat("a", 64)}}
	body, _ := json.Marshal(map[string]any{"kind": "collection", "section": "story", "file_name": "collection.zip", "size": len(payload), "entry": document})
	return uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/uploads", bytes.NewReader(body), -1), payload
}

func TestCollectionPublishingResumeHistoryAndIndependentOwnership(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	modAuthor, _ := publishingToken(t, h, issuer, "Mod author", "mod-author", "story")
	author, _ := publishingToken(t, h, issuer, "Collection author", "collection-author", "story")
	if w := publishRequest(t, h, modAuthor, "story", "shared_id", "0.1.0", "mod"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	for n, version := range []string{"0.1.0", "0.1.0", "0.1.1"} {
		open, payload := collectionUpload(t, h, author, "shared_id", version)
		if open.Code != 201 {
			t.Fatal(open.Code, open.Body.String())
		}
		state := decodeUpload(t, open)
		session := "/v1/uploads/" + state.UploadID
		middle := len(payload) / 2
		w := uploadCall(h, "192.0.2.1:1", author, "PATCH", session, brokenBody{strings.NewReader(string(payload[:middle]))}, 0)
		if state := decodeUpload(t, w); w.Code != 400 || state.Offset != int64(middle) {
			t.Fatal(w.Code, w.Body.String())
		}

		reopened, samePayload := collectionUpload(t, h, author, "shared_id", version)
		if !bytes.Equal(payload, samePayload) || reopened.Code != 201 {
			t.Fatal("collection fixture is not deterministic", reopened.Code)
		}
		resumed := decodeUpload(t, reopened)
		if resumed.UploadID != state.UploadID || resumed.Offset != int64(middle) {
			t.Fatal("collection reopening lost progress", resumed)
		}
		if got := decodeUpload(t, uploadCall(h, "192.0.2.1:1", author, "GET", session, nil, -1)); got.Offset != int64(middle) {
			t.Fatal(got)
		}
		if w = uploadCall(h, "192.0.2.1:1", author, "PATCH", session, bytes.NewReader(payload[middle:]), int64(middle)); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		first := uploadCall(h, "192.0.2.1:1", author, "POST", session+"/complete", nil, -1)
		second := uploadCall(h, "192.0.2.1:1", author, "POST", session+"/complete", nil, -1)
		if first.Code != 201 || second.Code != 201 || strings.TrimSpace(first.Body.String()) != strings.TrimSpace(second.Body.String()) {
			t.Fatal(first.Code, first.Body.String(), second.Body.String())
		}
		data := assertCatalog(t, request(h, "GET", "/v1/catalog", author), 1, 1)
		var entry struct {
			AuthorID  string `json:"author_id"`
			Downloads []struct {
				Version string   `json:"version"`
				URLs    []string `json:"urls"`
			} `json:"downloads"`
		}
		if err := json.Unmarshal(data.Collections[0], &entry); err != nil {
			t.Fatal(err)
		}
		count := 1
		if n == 2 {
			count = 2
		}
		if entry.AuthorID != "collection-author" || len(entry.Downloads) != count {
			t.Fatal(string(data.Collections[0]))
		}
		path := strings.TrimPrefix(entry.Downloads[0].URLs[0], "https://example.test")
		if got := request(h, "GET", path, ""); !bytes.Equal(got.Body.Bytes(), payload) {
			t.Fatal("collection download differs")
		}
	}
	if w, _ := collectionUpload(t, h, modAuthor, "shared_id", "0.1.2"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	impostor, _ := publishingToken(t, h, issuer, "Collection author", "impostor", "story")
	if w, _ := collectionUpload(t, h, impostor, "other", "0.1.0"); w.Code != 409 || !strings.Contains(w.Body.String(), "author_name_taken") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestCollectionImportPreservesAuthorPackagesAndReservesLegacy(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author", "story")
	open, payload := collectionUpload(t, h, token, "published", "0.1.0")
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	session := "/v1/uploads/" + decodeUpload(t, open).UploadID
	if w := uploadCall(h, "192.0.2.1:1", token, "PATCH", session, bytes.NewReader(payload), 0); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", session+"/complete", nil, -1); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	bundle, err := catalog.Parse([]byte(`{"sections":[{"id":"story","collections":[{"id":"legacy","name":"Legacy"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.ReplaceCatalog(context.Background(), bundle); err != nil {
		t.Fatal(err)
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 0, 2)
	if w, _ := collectionUpload(t, h, token, "legacy", "0.1.0"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	collision, err := catalog.Parse([]byte(`{"sections":[{"id":"story","collections":[{"id":"published"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Store.ReplaceCatalog(context.Background(), collision); err == nil {
		t.Fatal("import overwrote author collection")
	}
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 0, 2)
}

func TestCollectionUploadSizeAndMetadata(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "author", "story")
	for _, field := range []string{`"cover":"https://bad.invalid/cover.png"`, `"settings":{"x":true}`, `"mechanics":[{"mods":"bad"}]`, `"entry":{"optional":true}`, `"script":"evil.cs"`} {
		body := fmt.Sprintf(`{"kind":"collection","section":"story","file_name":"game.zip","size":1,"entry":{"id":"game","version":"0.1.0","downloads":[{"version":"0.1.0","archive_sha256":"%s","install_sha256":"%s"}],%s}}`, strings.Repeat("a", 64), strings.Repeat("a", 64), field)
		if w := uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/uploads", strings.NewReader(body), -1); w.Code != 400 {
			t.Fatal(field, w.Code, w.Body.String())
		}
	}
	body := fmt.Sprintf(`{"kind":"collection","section":"story","file_name":"game.zip","size":%d,"entry":%s}`, catalog.MaxCollectionBytes+1, uploadEntry("game", "0.1.0", "x"))
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/uploads", strings.NewReader(body), -1); w.Code != 413 {
		t.Fatal(w.Code, w.Body.String())
	}
}
