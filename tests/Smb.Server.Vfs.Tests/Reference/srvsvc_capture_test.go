package vfs_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortSrvsvcShareCapture(t *testing.T) {
	request, err := hex.DecodeString("050000031000000018000000786543210000000000000f00")
	if err != nil {
		t.Fatal(err)
	}
	check := func(stage string, handler vfs.PipeHandler, want []byte) {
		t.Helper()
		if got := handler(request); !bytes.Equal(got, want) {
			t.Fatalf("%s: got %x, want %x", stage, got, want)
		}
	}
	vector := func(stage string, shares [][2]string) []byte {
		t.Helper()
		response := vfs.SrvsvcHandler(shares)(request)
		t.Logf("%s: %x", stage, response)
		return response
	}

	empty := vector("empty", [][2]string{})
	blank := vector("blank", [][2]string{{"", ""}})
	vector("registration order", [][2]string{
		{"IPC$", "Remote IPC"}, {"DATA", ""}, {"caf\u00e9", ""},
		{"data", ""}, {"DATA", ""}, {"cafe\u0301", ""},
	})
	check("zero-initialized entry", vfs.SrvsvcHandler(make([][2]string, 1)), blank)
	var nilShares [][2]string
	check("nil", vfs.SrvsvcHandler(nilShares), empty)
	emptyShares := make([][2]string, 0, 1)
	emptyHandler := vfs.SrvsvcHandler(emptyShares)
	emptyShares = append(emptyShares, [2]string{"DATA", "Files"})
	check("append to empty", emptyHandler, empty)

	shares := make([][2]string, 1, 2)
	shares[0] = [2]string{"DATA", "Files"}
	initial := vector("initial", [][2]string{{"DATA", "Files"}})
	replacement := vector("replacement", [][2]string{{"EDIT", "Updated"}})
	handler := vfs.SrvsvcHandler(shares)
	check("initial entries", handler, initial)
	shares = append(shares, [2]string{"MORE", ""})
	check("append within capacity", handler, initial)
	shares[0] = [2]string{"EDIT", "Updated"}
	check("replace in original storage", handler, replacement)

	original := shares
	shares = append(shares, [2]string{"GROW", ""})
	check("append beyond capacity", handler, replacement)
	shares[0] = [2]string{"DATA", "Files"}
	check("replace in new storage", handler, replacement)
	original[0] = [2]string{"DATA", "Files"}
	check("replace through original slice", handler, initial)
}
