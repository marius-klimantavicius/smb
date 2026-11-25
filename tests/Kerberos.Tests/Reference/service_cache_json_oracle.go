// Command service_cache_json_oracle writes redacted service cache JSON from pinned gokrb5.
package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	reference := os.Args[1]
	cache := client.NewCache()
	writeCache(reference, "empty", cache)

	east := time.FixedZone("east", (5*60+45)*60)
	west := time.FixedZone("west", -210*60)
	cache.Entries["key/😀"] = client.CacheEntry{
		SPN:        "service/a",
		AuthTime:   time.Date(2026, 11, 25, 9, 8, 7, 123456700, east),
		StartTime:  time.Date(2026, 11, 25, 9, 9, 7, 0, east),
		EndTime:    time.Date(2026, 11, 25, 10, 8, 7, 0, east),
		RenewTill:  time.Date(2026, 11, 26, 9, 8, 7, 0, east),
		Ticket:     messages.Ticket{Realm: "SYNTHETIC.TICKET"},
		SessionKey: types.EncryptionKey{KeyType: 17, KeyValue: []byte("synthetic-key")},
	}
	cache.Entries["key/\ue000"] = client.CacheEntry{
		SPN:      "service/É<&>😀\u2028\u2029",
		AuthTime: time.Date(2026, 11, 26, 18, 17, 16, 120000000, west),
		EndTime:  time.Date(2026, 11, 27, 1, 0, 0, 0, west),
	}
	cache.Entries["key/early"] = client.CacheEntry{
		SPN:      "service/z\"\\u003c\n",
		AuthTime: time.Date(2026, 11, 25, 9, 8, 7, 0, time.UTC),
	}
	writeCache(reference, "populated", cache)
	cache.RemoveEntry("key/\ue000")
	writeCache(reference, "removed", cache)

	// Print exposes the JSON produced by the real client's private cache after FILE import.
	time.Local = time.UTC
	encoded, err := os.ReadFile(filepath.Join(reference, "ccache.hex"))
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	must(err)
	var fileCache credentials.CCache
	must(fileCache.Unmarshal(data))
	cl, err := client.NewFromCCache(&fileCache, config.New())
	must(err)
	defer cl.Destroy()
	var diagnostics bytes.Buffer
	cl.Print(&diagnostics)
	_, after, found := bytes.Cut(diagnostics.Bytes(), []byte("\nService ticket cache:\n"))
	if !found {
		panic("missing service ticket cache in client diagnostics")
	}
	metadata, _, found := bytes.Cut(after, []byte("\nSettings:\n"))
	if !found {
		panic("missing settings in client diagnostics")
	}
	writeJSON(reference, "file", metadata)
}

func writeCache(reference, name string, cache *client.Cache) {
	metadata, err := cache.JSON()
	must(err)
	writeJSON(reference, name, []byte(metadata))
}

func writeJSON(reference, name string, metadata []byte) {
	must(os.WriteFile(filepath.Join(reference, "service-cache-json-"+name+".json"), metadata, 0644))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
