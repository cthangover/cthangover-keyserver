package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func consentCall(h *Handler, token, body string) *httptest.ResponseRecorder {
	return uploadCall(h, "192.0.2.1:1", token, "POST", "/v1/author-consent", strings.NewReader(body), -1)
}

func assertConsent(t *testing.T, h *Handler, token, version string, accepted bool) {
	t.Helper()
	w := request(h, "GET", "/v1/publishing", token)
	var body struct {
		Consent struct {
			Version, URL string
			Accepted     bool
		} `json:"author_consent"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Consent.Version != version || body.Consent.URL != h.AuthorConsentURL || body.Consent.Accepted != accepted {
		t.Fatal("unexpected consent permissions", w.Code, w.Body.String())
	}
}

func TestAuthorConsentPublicationLifecycle(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	token, _ := publishingToken(t, h, issuer, "Author", "consenting-author", "story")
	// Third-party servers keep their previous protocol and publication behavior.
	if w := request(h, "GET", "/v1/publishing", token); w.Code != 200 || strings.Contains(w.Body.String(), "author_consent") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, token, "story", "legacy", "1", "bytes"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	h.AuthorConsentVersion, h.AuthorConsentURL = "2026-11-09", "https://cthangover.ru/consent-author.html"
	assertConsent(t, h, token, h.AuthorConsentVersion, false)
	if w := publishRequest(t, h, token, "story", "new", "1", "bytes"); w.Code != 403 || !strings.Contains(w.Body.String(), "author_consent_required") {
		t.Fatal(w.Code, w.Body.String())
	}
	// Refusal affects publication alone, including after withdrawal.
	assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 0)
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"accepted":true}` {
		t.Fatal(w.Code, w.Body.String())
	}
	assertConsent(t, h, token, h.AuthorConsentVersion, true)
	// A repeated acceptance is safe after a lost HTTP response.
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	open := openUpload(h, "192.0.2.1:1", token, "story", "new", "1", "bytes", 5)
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	path := "/v1/uploads/" + decodeUpload(t, open).UploadID
	if w := uploadCall(h, "192.0.2.1:1", token, "PATCH", path, strings.NewReader("bytes"), 0); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := h.Store.WithdrawAuthorConsent(context.Background(), "consenting-author", h.Now()); err != nil {
		t.Fatal(err)
	}
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", path+"/complete", nil, -1); w.Code != 403 || !strings.Contains(w.Body.String(), "author_consent_required") {
		t.Fatal(w.Code, w.Body.String())
	}
	assertConsent(t, h, token, h.AuthorConsentVersion, false)
	c := assertCatalog(t, request(h, "GET", "/v1/catalog", token), 1, 0)
	if w := request(h, "GET", downloadPath(t, c), ""); w.Code != 200 || w.Body.String() != "bytes" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", path+"/complete", nil, -1); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	// Stable author identity retains the consent across key renewal/name changes.
	renewed, _ := publishingToken(t, h, issuer, "Renamed", "consenting-author", "story")
	assertConsent(t, h, renewed, h.AuthorConsentVersion, true)
	other, _ := publishingToken(t, h, issuer, "Other", "different-author", "story")
	assertConsent(t, h, other, h.AuthorConsentVersion, false)
	h.AuthorConsentVersion = "2026-11-10"
	assertConsent(t, h, renewed, h.AuthorConsentVersion, false)
	if w := publishRequest(t, h, renewed, "story", "new", "2", "bytes"); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", path+"/complete", nil, -1); w.Code != 403 {
		t.Fatal("cached completion bypassed new consent", w.Code, w.Body.String())
	}
}

func TestAuthorConsentAuthenticationVersionsAndBudget(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	now := h.Now()
	h.Now = func() time.Time { return now }
	h.AuthorConsentVersion, h.AuthorConsentURL = "2026-11-09", "https://example.test/consent"
	token, record := publishingToken(t, h, issuer, "Author", "stable", "story")
	reader, _ := publishingToken(t, h, issuer, "Reader", "", "story")
	for _, auth := range []string{"", "invalid", reader} {
		if w := consentCall(h, auth, `{"version":"2026-11-09"}`); w.Code != 403 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, body := range []string{`{}`, `null`, `{"version":"old"}`, `{"version":""}`, `{"version":1}`, `{"version":"2026-11-09","accepted":true}`, `{"version":"2026-11-09"}{}`, strings.Repeat("x", 1025)} {
		if w := consentCall(h, token, body); w.Code != 400 {
			t.Fatal(body, w.Code, w.Body.String())
		}
	}
	if w := request(h, "GET", "/v1/author-consent", token); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal(w.Code, w.Body.String())
	}
	assertConsent(t, h, token, h.AuthorConsentVersion, false)
	// This endpoint consumes the exact same per-key budget as /v1/publishing.
	h.requestsByKey = newWindowLimiter(2, time.Minute)
	if w := request(h, "GET", "/v1/publishing", token); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "GET", "/v1/publishing", token); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := h.Store.Revoke(context.Background(), record.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestAuthorConsentAdminExemptionAndVersionDuringUpload(t *testing.T) {
	h, issuer, _ := publishingFixture(t)
	h.AuthorConsentVersion, h.AuthorConsentURL = "2026-11-09", "https://example.test/consent"
	admin, _ := adminToken(t, h, issuer)
	if w := request(h, "GET", "/v1/publishing", admin); w.Code != 200 || strings.Contains(w.Body.String(), "author_consent") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := publishRequest(t, h, admin, "story", "admin", "1", "bytes"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	token, _ := publishingToken(t, h, issuer, "Author", "stable", "story")
	if w := consentCall(h, token, `{"version":"2026-11-09"}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	open := openUpload(h, "192.0.2.1:1", token, "story", "later", "1", "bytes", 5)
	if open.Code != 201 {
		t.Fatal(open.Code, open.Body.String())
	}
	path := "/v1/uploads/" + decodeUpload(t, open).UploadID
	if w := uploadCall(h, "192.0.2.1:1", token, "PATCH", path, strings.NewReader("bytes"), 0); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	h.AuthorConsentVersion = "2026-11-10"
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", path+"/complete", nil, -1); w.Code != 403 || !strings.Contains(w.Body.String(), "author_consent_required") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := consentCall(h, token, `{"version":"2026-11-10"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := uploadCall(h, "192.0.2.1:1", token, "POST", path+"/complete", nil, -1); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}
