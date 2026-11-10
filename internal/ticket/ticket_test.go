package ticket

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeConfidentialityAndBinding(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	i, s, err := Generate("service-a")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Validate(); err != nil {
		t.Fatal(err)
	}
	token, r, err := Issue(i, "Алиса", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != TokenChars || strings.Contains(token, "=") {
		t.Fatal("unexpected encoding/length")
	}
	raw, err := Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("Алиса")) || bytes.Contains(raw, []byte("story")) {
		t.Fatal("plaintext identity exposed")
	}
	c, err := Open(s, r, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.User != "Алиса" || len(c.Sections) != 1 || c.Sections[0] != "story" || c.IssuedAt != now.Unix() || len(c.ID) != 64 {
		t.Fatalf("wrong claims: %+v", c)
	}
	other, otherRecord, err := Issue(i, "Алиса", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if other == token || otherRecord.TokenHash == r.TokenHash {
		t.Fatal("tokens not randomized")
	}
	tampered := append([]byte(nil), raw...)
	tampered[24] ^= 1
	if _, err = Open(s, r, tampered, now); err == nil {
		t.Fatal("tampered token accepted")
	}
	changed := r
	changed.Encapsulation = append([]byte(nil), r.Encapsulation...)
	changed.Encapsulation[0] ^= 1
	if _, err = Open(s, changed, raw, now); err == nil {
		t.Fatal("tampered KEM accepted")
	}
	changed = r
	changed.Signature = append([]byte(nil), r.Signature...)
	changed.Signature[0] ^= 1
	if _, err = Open(s, changed, raw, now); err == nil {
		t.Fatal("tampered signature accepted")
	}
	if _, err = Open(s, otherRecord, raw, now); err == nil {
		t.Fatal("record substitution accepted")
	}
	_, wrong, err := Generate("service-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Open(wrong, r, raw, now); err == nil {
		t.Fatal("wrong keys accepted")
	}
	wrong = s
	wrong.Audience = "service-b"
	if _, err = Open(wrong, r, raw, now); err == nil {
		t.Fatal("wrong audience accepted")
	}
	// Decryption-key compromise alone cannot produce a registered signature.
	forged := r
	forged.TokenHash = Hash(tampered)
	if err = CheckRecord(s, forged); err == nil {
		t.Fatal("modified digest accepted")
	}
}

func TestExpiryAndInputValidation(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	i, s, err := Generate("a")
	if err != nil {
		t.Fatal(err)
	}
	token, r, err := Issue(i, "bob", []string{"premium"}, now, now.Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := Decode(token)
	if _, err = Open(s, r, raw, now.Add(time.Minute)); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err = Open(s, r, raw, now.Add(-2*time.Minute)); err == nil {
		t.Fatal("future-issued token accepted")
	}
	for _, tc := range []struct {
		user     string
		sections []string
	}{
		{"", []string{"a"}}, {"bob", nil}, {"bob", []string{"a", "a"}}, {"bob\nb", []string{"a"}}, {"bob", []string{strings.Repeat("x", 65)}}, {"bob", []string{"../admin"}},
	} {
		if _, _, err = Issue(i, tc.user, tc.sections, now, 0); err == nil {
			t.Fatalf("invalid claims accepted: %+v", tc)
		}
	}
	for _, text := range []string{"", strings.Repeat("!", TokenChars), token + "=", token[:100], strings.Repeat("A", TokenChars+1)} {
		if _, err = Decode(text); err == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
	// A structurally correct random ciphertext has no valid registration.
	random := base64.RawURLEncoding.EncodeToString(make([]byte, TokenBytes))
	raw, _ = Decode(random)
	if _, err = Open(s, r, raw, now); err == nil {
		t.Fatal("random token accepted")
	}
}

// Inspect serves offline retention only: it reads an expired key that Open
// refuses, but never a token without its genuine registration.
func TestInspectReadsExpiredButOnlyGenuineKeys(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	i, s, err := Generate("a")
	if err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Hour).Unix()
	token, r, err := Issue(i, "bob", []string{"premium"}, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := Decode(token)
	later := now.Add(48 * time.Hour)
	if _, err = Open(s, r, raw, later); err == nil {
		t.Fatal("expired token accepted by Open")
	}
	c, err := Inspect(s, r, raw)
	if err != nil || c.ExpiresAt != expires || c.User != "bob" {
		t.Fatalf("Inspect did not read the expired key: %+v %v", c, err)
	}
	if _, err = Open(s, r, raw, now); err != nil {
		t.Fatal("Open refused a valid key after the refactoring:", err)
	}
	forged := r
	forged.Signature = append([]byte(nil), r.Signature...)
	forged.Signature[0] ^= 1
	if _, err = Inspect(s, forged, raw); err == nil {
		t.Fatal("Inspect accepted a forged registration")
	}
	other, _, err := Issue(i, "eve", []string{"premium"}, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	otherRaw, _ := Decode(other)
	if _, err = Inspect(s, r, otherRaw); err == nil {
		t.Fatal("Inspect accepted a token with another key's registration")
	}
}
