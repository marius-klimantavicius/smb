// Command credential_file_reuse_oracle checks the pinned FILE cache and keytab receivers.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
)

func main() {
	checkKeytab(fixture(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5))
	checkCache(fixture(testdata.CCACHE_TEST))
	fmt.Println("Pinned Go credential file reuse and keytab writer checks passed.")
}

func checkKeytab(data []byte) {
	tab := keytab.New()
	check(tab.Unmarshal(data) == nil && len(tab.Entries) == 12, "first keytab decode")
	input := append([]byte(nil), data...)
	check(tab.Unmarshal(input) == nil && len(tab.Entries) == 24, "second keytab decode")
	for i := range input {
		input[i] = 0
	}
	first, repeated := tab.Entries[0], tab.Entries[12]
	check(bytes.Equal(first.Key.KeyValue, repeated.Key.KeyValue), "decoded key ownership")
	repeated.Key.KeyValue[0] ^= 1
	check(first.Key.KeyValue[0] != repeated.Key.KeyValue[0], "independent decoded keys")
	repeated.Key.KeyValue[0] ^= 1

	want := append(append([]byte(nil), data...), data[2:]...)
	failure := errors.New("synthetic writer error")
	for _, test := range []struct {
		count int
		err   error
	}{{len(want), nil}, {0, failure}, {7, failure}, {11, nil}} {
		var output bytes.Buffer
		calls := 0
		count, err := tab.Write(writerFunc(func(p []byte) (int, error) {
			calls++
			check(bytes.Equal(p, want), "writer receives entire keytab")
			output.Write(p[:test.count])
			return test.count, test.err
		}))
		check(calls == 1 && count == test.count && err == test.err &&
			bytes.Equal(output.Bytes(), want[:test.count]), "writer result")
	}

	check(tab.Unmarshal([]byte{4, 1}) != nil && len(tab.Entries) == 24, "invalid keytab magic")
	check(tab.Unmarshal([]byte{5, 3}) != nil && len(tab.Entries) == 24, "invalid keytab version")
	encoded, err := tab.Marshal()
	check(err == nil && encoded[1] == 3, "keytab version read before validation")
	broken := append(append([]byte(nil), data...), 0, 0, 0, 10)
	check(tab.Unmarshal(broken) != nil && len(tab.Entries) == 36, "earlier keytab records survive error")

	mixed := keytab.New()
	instant := time.Unix(1600000000, 0)
	check(mixed.AddEntry("first", "R", "fixture-password", instant, 1, 23) == nil, "add v2 keytab entry")
	check(mixed.Unmarshal([]byte{5, 1, 0, 0, 0, 0}) == nil, "read empty v1 keytab")
	check(mixed.AddEntry("second", "R", "fixture-password", instant, 2, 23) == nil, "add v1 keytab entry")
	encoded, err = mixed.Marshal()
	check(err == nil && encoded[1] == 1, "write mixed v1 keytab")
	checkCounts(encoded, binary.NativeEndian)
	check(mixed.Unmarshal(data) == nil && len(mixed.Entries) == 14, "append to mixed keytab")
	encoded, err = mixed.Marshal()
	check(err == nil && encoded[1] == 2, "write mixed v2 keytab")
	checkCounts(encoded, binary.BigEndian)
	mixed.Entries[0], mixed.Entries[1] = mixed.Entries[1], mixed.Entries[0]
	check(mixed.Entries[0].Principal.String() == "second@R" && mixed.Entries[0].Principal.NumComponents == 2, "moved v1 entry")
	check(mixed.Entries[1].Principal.String() == "first@R" && mixed.Entries[1].Principal.NumComponents == 1, "moved v2 entry")
	encoded, err = mixed.Marshal()
	check(err == nil && binary.BigEndian.Uint16(encoded[6:8]) == 2, "moved entry wire count")

	one := keytab.New()
	check(one.Unmarshal([]byte{5, 1, 0, 0, 0, 0}) == nil, "empty v1")
	check(one.AddEntry("svc//名@input", "R@ONE", "fixture-password", instant, 3, 23) == nil, "add Unicode principal")
	added := one.Entries[0].Principal
	check(added.String() == "svc//名@R@ONE" && added.NumComponents == 4, "qualified v1 principal")
	encoded, err = one.Marshal()
	check(err == nil, "encode v1")
	decoded := keytab.New()
	check(decoded.Unmarshal(encoded) == nil, "decode v1")
	entry := decoded.Entries[0]
	check(entry.Principal.String() == added.String() && entry.Principal.NumComponents == 3, "decoded component count")
	entry.Principal.Realm = ""
	entry.Principal.Components = []string{"edited", "", "名", ""}
	entry.Principal.NumComponents = 4
	mixed.Entries = append(mixed.Entries[:0], entry)
	encoded, err = mixed.Marshal()
	check(err == nil, "encode edited v2")
	edited := keytab.New()
	check(edited.Unmarshal(encoded) == nil && len(edited.Entries) == 1 && edited.Entries[0].Principal.String() == "edited//名/@", "edited v2 principal")
}

func checkCounts(encoded []byte, order binary.ByteOrder) {
	second := 6 + int(order.Uint32(encoded[2:6]))
	check(order.Uint16(encoded[6:8]) == 1 && order.Uint16(encoded[second+4:second+6]) == 2,
		"retained keytab component counts")
}

func checkCache(data []byte) {
	var cache credentials.CCache
	check(cache.Unmarshal(data) == nil && len(cache.Credentials) == 3, "first cache decode")
	cache.Path = "fixture-path"
	first := cache.Credentials[0]
	header := cache.Header
	filtered := cache.GetEntries()
	input := append([]byte(nil), data...)
	input[15] ^= 1
	check(cache.Unmarshal(input) == nil && len(cache.Credentials) == 6, "second cache decode")
	found, ok := cache.GetEntry(first.Server.PrincipalName)
	check(ok && found == first && len(cache.GetEntries()) == 4, "accumulated cache order and filtering")
	check(len(filtered) == 2 && filtered[0] == first, "previous filtered cache result")
	check(!reflect.DeepEqual(header, cache.Header), "v4 header replacement")
	header = cache.Header
	cacheV3 := []byte{5, 3, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 'R', 0, 0, 0, 1, 'u'}
	check(cache.Unmarshal(cacheV3) == nil && cache.Version == 3, "read v3 cache")
	check(cache.GetClientRealm() == "R" && cache.GetClientPrincipalName().PrincipalNameString() == "u",
		"cache default principal replacement")
	check(reflect.DeepEqual(header, cache.Header) && cache.Path == "fixture-path" &&
		len(cache.Credentials) == 6, "v3 cache retains the path, header and prior credentials")
	for i := range input {
		input[i] = 0
	}
	repeated := cache.Credentials[3]
	check(bytes.Equal(first.Key.KeyValue, repeated.Key.KeyValue) && bytes.Equal(first.Ticket, repeated.Ticket),
		"decoded credential ownership")
	repeated.Ticket[0] ^= 1
	check(first.Ticket[0] != repeated.Ticket[0], "independent decoded tickets")

	invalidHeader := append([]byte(nil), data...)
	invalidHeader[5] = 2
	check(cache.Unmarshal(invalidHeader) != nil && cache.Version == 4 && len(cache.Credentials) == 6 &&
		reflect.DeepEqual(header, cache.Header) && cache.GetClientRealm() == "R", "invalid cache header")
}

func fixture(encoded string) []byte {
	b, err := hex.DecodeString(encoded)
	check(err == nil, "invalid reference fixture")
	return b
}

func check(condition bool, message string) {
	if !condition {
		panic(message)
	}
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }
