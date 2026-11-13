package catalog

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"testing"
)

func TestCollectionArchiveWhitelistAndMetadataBinding(t *testing.T) {
	for _, name := range []string{"locale/en.properties", "../escape", "https://bad", "mod.zip", "script.cs", "collection.json"} {
		var buffer bytes.Buffer
		z := zip.NewWriter(&buffer)
		w, _ := z.Create("collection.json")
		w.Write([]byte(`{"id":"game","version":"0.1.0"}`))
		w, _ = z.Create(name)
		w.Write([]byte("x"))
		z.Close()
		expected := map[string]json.RawMessage{"id": json.RawMessage(`"game"`), "version": json.RawMessage(`"0.1.0"`)}
		err := CheckCollectionArchive(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), expected)
		if (err == nil) != (name == "locale/en.properties") {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "locale/en.properties" {
			expected["version"] = json.RawMessage(`"0.1.1"`)
			if CheckCollectionArchive(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), expected) == nil {
				t.Fatal("metadata mismatch accepted")
			}
		}
	}
}
