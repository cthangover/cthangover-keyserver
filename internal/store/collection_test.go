package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cthangover/keyserver/internal/ticket"
)

func TestCollectionMigrationAndIndependentQuotas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`ALTER TABLE upload_sessions DROP COLUMN kind; PRAGMA user_version=6`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var kind string
	if err = s.db.QueryRow(`SELECT dflt_value FROM pragma_table_info('upload_sessions') WHERE name='kind'`).Scan(&kind); err != nil || kind != "'mod'" {
		t.Fatal(kind, err)
	}
	var schema int
	if err = s.db.QueryRow(`PRAGMA user_version`).Scan(&schema); err != nil || schema != 7 {
		t.Fatal(schema, err)
	}
	issuer, _, err := ticket.Generate("quota")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, record, err := ticket.IssueForAuthor(issuer, "Author", "author", []string{"story"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Import(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	claims := ticket.Claims{ID: strings.Repeat("a", 64), Audience: issuer.Audience, User: "Author", AuthorID: "author", IssuedAt: now.Unix(), Sections: []string{"story"}}
	for n := 0; n < MaxModsPerAuthor; n++ {
		if _, err = s.db.Exec(`INSERT INTO mod_owners(id,author_id) VALUES(?,?)`, fmt.Sprintf("mod%d", n), "author"); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.CheckPublishEntity(context.Background(), "collection", claims, record.TokenHash, "story", "new_collection", now); err != nil {
		t.Fatal("mod quota affected collection", err)
	}
	if err = s.CheckPublishEntity(context.Background(), "mod", claims, record.TokenHash, "story", "new_mod", now); !errors.Is(err, ErrModLimit) {
		t.Fatal(err)
	}
	for n := 0; n < MaxModsPerAuthor; n++ {
		if _, err = s.db.Exec(`INSERT INTO collection_owners(id,author_id) VALUES(?,?)`, fmt.Sprintf("collection%d", n), "author"); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.CheckPublishEntity(context.Background(), "collection", claims, record.TokenHash, "story", "new_collection", now); !errors.Is(err, ErrModLimit) {
		t.Fatal(err)
	}
	// Existing releases remain publishable at the quota.
	if err = s.CheckPublishEntity(context.Background(), "collection", claims, record.TokenHash, "story", "collection0", now); err != nil {
		t.Fatal(err)
	}

}
