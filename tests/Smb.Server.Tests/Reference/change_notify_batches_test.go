// Copy into smb/server at d07dc723a2926177b4bc20c806d95cb2c3b1c70a, then run
// GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortChangeNotify(Batches|FirstRecordBias|RawNames)$' -v ./smb/server
package server

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortChangeNotifyRawNames(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	file, err := backend.Open(ctx, vfs.OpenOptions{Path: "\xff", Disposition: vfs.DispositionCreate})
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotEntries(dir, ctx)
	if err := file.(vfs.Renamer).Rename(ctx, "\xfe", false); err != nil {
		t.Fatal(err)
	}
	events := diffEntries(before, snapshotEntries(dir, ctx), FileNotifyChangeFileName)
	if !slices.Equal(events, []notifyEvent{{fileActionAdded, "\xfe"}, {fileActionRemoved, "\xff"}}) {
		t.Fatalf("unexpected raw-name events: %#v", events)
	}
	want := "000000000100000002000000fdff" + "000000000200000002000000fdff"
	if got := hex.EncodeToString(buildChangeNotifyBody(events, 28)); got != want {
		t.Fatalf("notification body %s, want %s", got, want)
	}
}

func TestPortChangeNotifyBatches(t *testing.T) {
	ctx := context.Background()
	const all = FileNotifyChangeFileName | FileNotifyChangeSize
	const trials = 4096

	for _, large := range []bool{false, true} {
		backend := newMemBackend()
		put := func(name string, disposition uint32, size int) {
			t.Helper()
			h, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: disposition})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.Write(ctx, 0, make([]byte, size)); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"a-grow", "b-gone", "c-grow", "d-gone", "e-same"} {
			put(name, vfs.DispositionCreate, 1)
		}
		if large {
			for _, name := range []string{"g-same", "h-same", "i-same", "j-same"} {
				put(name, vfs.DispositionCreate, 1)
			}
		}
		dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
		if err != nil {
			t.Fatal(err)
		}
		before := make([]map[string]uint64, trials)
		for i := range before {
			before[i] = snapshotEntries(dir, ctx)
		}
		for _, name := range []string{"b-gone", "d-gone"} {
			if err := backend.Remove(ctx, name); err != nil {
				t.Fatal(err)
			}
		}
		removedOnly := make([]map[string]uint64, trials)
		for i := range removedOnly {
			removedOnly[i] = snapshotEntries(dir, ctx)
		}
		put("a-grow", vfs.DispositionOpen, 4)
		put("c-grow", vfs.DispositionOpen, 3)
		for _, name := range []string{"b-é", "d-😀", "f-long-name"} {
			put(name, vfs.DispositionCreate, 1)
		}

		currentOrder := []notifyEvent{{3, "a-grow"}, {1, "b-é"}, {3, "c-grow"}, {1, "d-😀"}, {1, "f-long-name"}}
		removalOrder := []notifyEvent{{2, "b-gone"}, {2, "d-gone"}}
		filters := []uint32{all, 0, FileNotifyChangeFileName, FileNotifyChangeDirName, FileNotifyChangeSize, FileNotifyChangeLastWrite}
		limits := []uint32{0, 17, 18, 34, 41, 42, 165, 166, 4096}
		counts := make(map[[2]uint32]map[string]bool)
		removedFirst := make(map[string]bool)
		for i, old := range before {
			cur := snapshotEntries(dir, ctx)
			for _, filter := range filters {
				events := diffEntries(old, cur, filter)
				var wantCurrent, wantRemoved []notifyEvent
				for _, event := range currentOrder {
					if event.action == 1 || filter&FileNotifyChangeSize != 0 {
						wantCurrent = append(wantCurrent, event)
					}
				}
				if filter&(FileNotifyChangeFileName|FileNotifyChangeDirName) != 0 {
					wantRemoved = removalOrder
				}
				if len(events) != len(wantCurrent)+len(wantRemoved) ||
					!notifyBatchMatches(events[:len(wantCurrent)], wantCurrent, large) ||
					!notifyBatchMatches(events[len(wantCurrent):], wantRemoved, large) {
					t.Fatalf("large=%v filter=%x unexpected events: %v", large, filter, events)
				}
				for _, limit := range limits {
					key := [2]uint32{filter, limit}
					if counts[key] == nil {
						counts[key] = make(map[string]bool)
					}
					counts[key][hex.EncodeToString(buildChangeNotifyBody(events, limit))] = true
				}
			}
			removedFirst[string(buildChangeNotifyBody(diffEntries(old, removedOnly[i], all), 24))] = true
		}
		for limit, want := range map[uint32]int{0: 1, 17: 1, 18: 3, 34: 5, 41: 5, 42: 5, 165: 10, 166: 10} {
			if !large && len(counts[[2]uint32{all, limit}]) != want {
				t.Fatalf("small map at %d bytes: got %d distinct bodies, want %d", limit, len(counts[[2]uint32{all, limit}]), want)
			}
		}
		if len(counts[[2]uint32{all, 34}]) != len(currentOrder) {
			t.Fatalf("large=%v: expected each current event to appear alone in a 34-byte buffer", large)
		}
		if len(removedFirst) != 2 {
			t.Fatalf("large=%v: expected either removal to appear first, got %d bodies", large, len(removedFirst))
		}
		if !large && (!counts[[2]uint32{all, 18}]["00000000010000000600000062002d00e900"] ||
			!counts[[2]uint32{all, 18}]["00000000010000000600000064002d0000f6"]) {
			t.Fatal("did not observe both 18-byte UTF-16 records")
		}
		t.Logf("large=%v: distinct bodies for 18/41/42/165/166 bytes: %d/%d/%d/%d/%d", large,
			len(counts[[2]uint32{all, 18}]), len(counts[[2]uint32{all, 41}]), len(counts[[2]uint32{all, 42}]),
			len(counts[[2]uint32{all, 165}]), len(counts[[2]uint32{all, 166}]))
	}
}

func notifyBatchMatches(got, want []notifyEvent, large bool) bool {
	if len(want) == 0 {
		return len(got) == 0
	}
	if large {
		for _, event := range want {
			if !slices.Contains(got, event) {
				return false
			}
		}
		return true
	}
	first := slices.Index(want, got[0])
	return first >= 0 && slices.Equal(got, append(slices.Clone(want[first:]), want[:first]...))
}

func TestPortChangeNotifyFirstRecordBias(t *testing.T) {
	const trials = 100000
	// Measured with Go 1.26.0 on linux/amd64. Nine entries leave the small map;
	// fifteen entries reinsert the occupied slots of the initial two-group table.
	references := [][]float64{
		{0.311, 0.172, 0.110, 0.081, 0.072, 0.065, 0.063, 0.064, 0.062},
		{0.157, 0.125, 0.101, 0.083, 0.072, 0.060, 0.052, 0.047, 0.044, 0.041, 0.042, 0.045, 0.048, 0.052, 0.032},
	}
	ctx := context.Background()
	for _, reference := range references {
		backend := newMemBackend()
		byRecord := make(map[string]int)
		for i := range reference {
			name := fmt.Sprintf("file-%04d", i)
			if _, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: vfs.DispositionCreate}); err != nil {
				t.Fatal(err)
			}
			byRecord[string(buildChangeNotifyBody([]notifyEvent{{1, name}}, 30))] = i
		}
		dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
		if err != nil {
			t.Fatal(err)
		}
		counts := make([]int, len(reference))
		for range trials {
			current := snapshotEntries(dir, ctx)
			body := buildChangeNotifyBody(diffEntries(nil, current, FileNotifyChangeFileName), 30)
			i, ok := byRecord[string(body)]
			if !ok {
				t.Fatalf("unexpected first record: %x", body)
			}
			counts[i]++
		}
		for i, want := range reference {
			rate := float64(counts[i]) / trials
			if math.Abs(rate-want) > 0.01 {
				t.Fatalf("size=%d index=%d got %.3f, expected approximately %.3f", len(reference), i, rate, want)
			}
		}
		t.Logf("size=%d first-record counts in %d fresh maps: %v", len(reference), trials, counts)
	}
}
