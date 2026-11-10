// Package ticket implements the versioned, database-backed license envelope.
// The bearer ciphertext is compact; detached ML-KEM material and the issuer's
// ML-DSA signature are stored in the registry, not given to the user.
package ticket

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	Version    = 1
	TokenBytes = 768
	TokenChars = 1024
	nonceSize  = 12
	plainSize  = TokenBytes - nonceSize - 16
	domain     = "cthangover-keyserver/ticket/v1"
)

var ErrInvalid = errors.New("invalid ticket")

type Issuer struct {
	Version          int    `json:"version"`
	KeyID            string `json:"key_id"`
	Audience         string `json:"audience"`
	SigningPrivate   []byte `json:"signing_private"`
	EncryptionPublic []byte `json:"encryption_public"`
}

type Server struct {
	Version        int    `json:"version"`
	KeyID          string `json:"key_id"`
	Audience       string `json:"audience"`
	SigningPublic  []byte `json:"signing_public"`
	DecryptionSeed []byte `json:"decryption_seed"`
}

// Record contains no bearer token and no plaintext identity. Its signature
// binds the ciphertext hash, encapsulation, version, and master-key identity.
type Record struct {
	Version       int    `json:"version"`
	KeyID         string `json:"key_id"`
	TokenHash     string `json:"token_hash"`
	Encapsulation []byte `json:"encapsulation"`
	Signature     []byte `json:"signature"`
}

type Claims struct {
	ID        string   `json:"id"`
	IssuedAt  int64    `json:"issued_at"`
	User      string   `json:"user"`
	Sections  []string `json:"sections"`
	Audience  string   `json:"audience"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
	AuthorID  string   `json:"author_id,omitempty"`
	Admin     bool     `json:"admin,omitempty"`
}

func Generate(audience string) (Issuer, Server, error) {
	if !validText(audience, 128) {
		return Issuer{}, Server{}, errors.New("invalid audience")
	}
	pk, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return Issuer{}, Server{}, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return Issuer{}, Server{}, err
	}
	priv, err := sk.MarshalBinary()
	if err != nil {
		return Issuer{}, Server{}, err
	}
	pub, err := pk.MarshalBinary()
	if err != nil {
		return Issuer{}, Server{}, err
	}
	ek := dk.EncapsulationKey().Bytes()
	h := sha512.New()
	h.Write([]byte(domain))
	h.Write(pub)
	h.Write(ek)
	h.Write([]byte(audience))
	id := hex.EncodeToString(h.Sum(nil)[:16])
	return Issuer{Version, id, audience, priv, ek}, Server{Version, id, audience, pub, dk.Bytes()}, nil
}

func (s Server) Validate() error {
	if s.Version != Version || len(s.KeyID) != 32 || !validText(s.Audience, 128) {
		return errors.New("invalid server key configuration")
	}
	if _, err := hex.DecodeString(s.KeyID); err != nil {
		return err
	}
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(s.SigningPublic); err != nil {
		return fmt.Errorf("signing public key: %w", err)
	}
	_, err := mlkem.NewDecapsulationKey1024(s.DecryptionSeed)
	return err
}

func Issue(i Issuer, user string, sections []string, now time.Time, expires int64) (string, Record, error) {
	return IssueForAuthor(i, user, "", sections, now, expires)
}

// IssueForAuthor binds publishing to an issuer-managed stable identity. Empty
// authorID preserves read-only legacy grants. Reissues must reuse the same ID.
func IssueForAuthor(i Issuer, user, authorID string, sections []string, now time.Time, expires int64) (string, Record, error) {
	return IssueWithAccess(i, user, authorID, sections, false, now, expires)
}

// IssueWithAccess puts scopes and the administrator role inside the signed,
// encrypted envelope. A wildcard alone never grants administrative ownership.
// Administrator keys always expire (expires != 0): a leaked permanent master
// key would otherwise stay valid until someone notices and revokes it.
func IssueWithAccess(i Issuer, user, authorID string, sections []string, admin bool, now time.Time, expires int64) (string, Record, error) {
	if admin {
		sections = []string{"*"}
	}
	if i.Version != Version || len(i.KeyID) != 32 {
		return "", Record{}, errors.New("invalid issuer configuration")
	}
	if _, err := hex.DecodeString(i.KeyID); err != nil {
		return "", Record{}, err
	}
	var sk mldsa87.PrivateKey
	if err := sk.UnmarshalBinary(i.SigningPrivate); err != nil {
		return "", Record{}, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(i.EncryptionPublic)
	if err != nil {
		return "", Record{}, err
	}
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		return "", Record{}, err
	}
	c := Claims{ID: hex.EncodeToString(id), IssuedAt: now.Unix(), User: user, Sections: append([]string(nil), sections...), Audience: i.Audience, ExpiresAt: expires, AuthorID: authorID, Admin: admin}
	if !c.Valid(now, i.Audience) {
		return "", Record{}, errors.New("invalid claims or expiry (user/scope/audience too long, invalid sections, expiry not in future, or administrator key without expiry)")
	}
	plain := make([]byte, plainSize)
	if _, err = rand.Read(plain); err != nil {
		return "", Record{}, err
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", Record{}, err
	}
	if len(payload) > len(plain)-2 {
		return "", Record{}, errors.New("claims exceed token capacity")
	}
	binary.BigEndian.PutUint16(plain[:2], uint16(len(payload)))
	copy(plain[2:], payload)
	shared, encapsulation := ek.Encapsulate()
	aead, err := envelope(shared, i.KeyID)
	if err != nil {
		return "", Record{}, err
	}
	nonce := make([]byte, nonceSize)
	if _, err = rand.Read(nonce); err != nil {
		return "", Record{}, err
	}
	raw := aead.Seal(nonce, nonce, plain, aad(i.KeyID, encapsulation))
	token := base64.RawURLEncoding.EncodeToString(raw)
	r := Record{Version, i.KeyID, Hash(raw), encapsulation, make([]byte, mldsa87.SignatureSize)}
	err = mldsa87.SignTo(&sk, recordMessage(r), []byte(domain), true, r.Signature)
	if err != nil {
		return "", Record{}, err
	}
	return token, r, nil
}

func Decode(token string) ([]byte, error) {
	if len(token) != TokenChars {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != TokenBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}

func Hash(raw []byte) string { h := sha512.Sum512(raw); return hex.EncodeToString(h[:]) }

func CheckRecord(s Server, r Record) error {
	if r.Version != Version || r.KeyID != s.KeyID || len(r.TokenHash) != 128 || strings.ToLower(r.TokenHash) != r.TokenHash || len(r.Encapsulation) != mlkem.CiphertextSize1024 || len(r.Signature) != mldsa87.SignatureSize {
		return ErrInvalid
	}
	if _, err := hex.DecodeString(r.TokenHash); err != nil {
		return ErrInvalid
	}
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(s.SigningPublic); err != nil {
		return err
	}
	if !mldsa87.Verify(&pk, recordMessage(r), []byte(domain), r.Signature) {
		return ErrInvalid
	}
	return nil
}

// Open authenticates a bearer: the registration must be signed by the issuer,
// bound to this exact token, and its claims valid now for this audience.
func Open(s Server, r Record, raw []byte, now time.Time) (Claims, error) {
	c, err := Inspect(s, r, raw)
	if err != nil {
		return Claims{}, err
	}
	if !c.Valid(now, s.Audience) {
		return Claims{}, ErrInvalid
	}
	return c, nil
}

// Inspect decrypts the claims of a token whose registration is genuine, but
// does not judge them: an expired or otherwise invalid key is returned as is.
// Only offline tooling (data retention in keyissuer) may use it; every access
// decision must go through Open.
func Inspect(s Server, r Record, raw []byte) (Claims, error) {
	if len(raw) != TokenBytes || r.TokenHash != Hash(raw) {
		return Claims{}, ErrInvalid
	}
	if err := CheckRecord(s, r); err != nil {
		return Claims{}, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(s.DecryptionSeed)
	if err != nil {
		return Claims{}, err
	}
	shared, err := dk.Decapsulate(r.Encapsulation)
	if err != nil {
		return Claims{}, ErrInvalid
	}
	aead, err := envelope(shared, s.KeyID)
	if err != nil {
		return Claims{}, err
	}
	plain, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], aad(s.KeyID, r.Encapsulation))
	if err != nil || len(plain) != plainSize {
		return Claims{}, ErrInvalid
	}
	n := int(binary.BigEndian.Uint16(plain[:2]))
	if n < 1 || n > len(plain)-2 {
		return Claims{}, ErrInvalid
	}
	var c Claims
	if err = json.Unmarshal(plain[2:2+n], &c); err != nil {
		return Claims{}, ErrInvalid
	}
	return c, nil
}

// AdminAuthorID is the default publisher identity of administrator keys. An
// ordinary key may not carry it: it would silently share ownership of every
// mod created through an administrator key.
const AdminAuthorID = "admin"

func (c Claims) Valid(now time.Time, audience string) bool {
	if (c.Admin && (c.AuthorID == "" || c.ExpiresAt == 0 || len(c.Sections) != 1 || c.Sections[0] != "*")) || (!c.Admin && c.AuthorID == AdminAuthorID) || (c.AuthorID != "" && !ValidSection(c.AuthorID)) || len(c.ID) != 64 || c.Audience != audience || !validText(c.Audience, 128) || !validText(c.User, 128) || !ValidScopes(c.Sections) || c.IssuedAt <= 0 || c.IssuedAt > now.Unix()+60 {
		return false
	}
	if _, err := hex.DecodeString(c.ID); err != nil {
		return false
	}
	return c.ExpiresAt == 0 || (c.ExpiresAt > c.IssuedAt && now.Unix() < c.ExpiresAt)
}

// ValidSection checks section, mod, file and author IDs. The first character is
// a letter or digit: "." and ".." are path components, and names starting with
// a dot are hidden from the storage-root scanner, so such an ID could never be
// mirrored or reconciled with the administrator's folders.
func ValidSection(s string) bool {
	if len(s) == 0 || len(s) > 64 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
func ValidSections(sections []string) bool {
	if len(sections) == 0 || len(sections) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, section := range sections {
		if !ValidSection(section) || seen[section] {
			return false
		}
		seen[section] = true
	}
	return true
}

func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func envelope(shared []byte, id string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha512.New, shared, nil, domain+"/aes-256-gcm/"+id, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func aad(id string, enc []byte) []byte { return append([]byte(domain+"/"+id+"/"), enc...) }
func recordMessage(r Record) []byte {
	return append([]byte(domain+"/signature/"+r.KeyID+"/"+r.TokenHash+"/"), r.Encapsulation...)
}
