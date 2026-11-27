package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortLockingWorkflows(t *testing.T) {
	managed := os.Getenv("SMB_FIXTURE_SERVER") == "managed"
	backend, err := vfs.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client, peer := newPipeConns()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(backend)
	server.maxCredits = defaultMaxCredits
	defer serveOn(server, peer)()
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)

	endian := binary.LittleEndian
	var messageID uint64 = 3
	send := func(request []byte) (wire.Header, []byte) {
		t.Helper()
		endian.PutUint16(request[6:8], 1)
		endian.PutUint64(request[24:32], messageID)
		messageID++
		mustWrite(t, fc, request)
		return readReply(t, fc)
	}
	connectTree := func() uint32 {
		t.Helper()
		header, _ := send(buildTreeConnect(session, `\\server\share`))
		if header.Command != wire.CmdTreeConnect || header.Status != wire.StatusSuccess || header.TreeId == tree {
			t.Fatalf("unexpected new tree response %+v", header)
		}
		return header.TreeId
	}
	// Use a nonzero TreeId to check the unsolicited packet's binding.
	tree = connectTree()
	firstTree := tree

	exchange := func(step string, request []byte, wantStatus uint32) (wire.Header, []byte) {
		t.Helper()
		header, response := send(request)
		if header.Status != wantStatus || header.MessageId != messageID-1 ||
			header.Command != endian.Uint16(request[12:14]) ||
			header.SessionId != session || header.TreeId != tree ||
			header.Flags&wire.FlagServerToRedir == 0 || header.NextCommand != 0 {
			t.Fatalf("%s: got header %+v, want status 0x%08x and message ID %d", step, header, wantStatus, messageID-1)
		}
		return header, response[wire.HeaderSize:]
	}
	const exclusiveOplock = 0x08
	open := func(step, name string, disposition uint32, requested, granted byte) [16]byte {
		t.Helper()
		req := buildCreate(session, tree, name, disposition)
		req[67] = requested
		endian.PutUint32(req[88:92], 0x0012019f) // Read and write access.
		endian.PutUint32(req[96:100], 7)         // Share read, write and delete.
		header, body := exchange(step, req, wire.StatusSuccess)
		if len(body) != 89 || endian.Uint16(body) != 89 || body[2] != granted {
			t.Fatalf("%s: unexpected CREATE body %x", step, body)
		}
		t.Logf("%s: CREATE flags=%#x oplock=%#x FileId=%x", step, header.Flags, body[2], body[64:80])
		return [16]byte(body[64:80])
	}
	closeFile := func(step string, id [16]byte) {
		t.Helper()
		_, body := exchange(step, buildClose(session, tree, id), wire.StatusSuccess)
		if len(body) != 60 || endian.Uint16(body) != 60 {
			t.Fatalf("%s: unexpected CLOSE body %x", step, body)
		}
	}
	type element struct {
		offset, length uint64
		flags          uint32
	}
	shared := wire.LockFlagSharedLock | wire.LockFlagFailImmediately
	exclusive := wire.LockFlagExclusiveLock | wire.LockFlagFailImmediately
	unlock := wire.LockFlagUnlock
	lock := func(step string, id [16]byte, firstElement int, wantStatus uint32, elements ...element) {
		t.Helper()
		req := buildLock(session, tree, id, 0, 0, 0)[:wire.HeaderSize+24]
		req = append(req, make([]byte, firstElement-24+24*len(elements))...)
		endian.PutUint16(req[66:68], uint16(len(elements)))
		for i, entry := range elements {
			part := req[wire.HeaderSize+firstElement+i*24:]
			endian.PutUint64(part, entry.offset)
			endian.PutUint64(part[8:], entry.length)
			endian.PutUint32(part[16:], entry.flags)
		}
		_, body := exchange(step, req, wantStatus)
		wantBody := []byte{4, 0, 0, 0}
		if wantStatus != wire.StatusSuccess {
			wantBody = []byte{9, 0, 0, 0, 0, 0, 0, 0}
		}
		if !bytes.Equal(body, wantBody) {
			t.Fatalf("%s: got body %x, want %x", step, body, wantBody)
		}
	}

	const path = "locking-workflows.txt"
	grantedOplock := byte(exclusiveOplock)
	if managed {
		grantedOplock = 0 // SMB2_OPLOCK_LEVEL_NONE
	}
	first := open("initial open", path, wire.FileOverwriteIf, exclusiveOplock, grantedOplock)
	second := open("second open", path, wire.FileOpen, exclusiveOplock, 0)
	if first == second {
		t.Fatal("repeated opens returned the same FileId")
	}
	if !managed {
		notice, packet := readReply(t, fc)
		noticeBody := bytes.Clone(packet[wire.HeaderSize:])
		wantNotice := append([]byte{1, 0, 24, 0, 1, 0, 0, 0}, first[:]...)
		if notice.Command != wire.CmdOplockBreak || notice.Status != wire.StatusSuccess ||
			notice.Flags != wire.FlagServerToRedir|wire.FlagAsyncCommand || notice.MessageId != 0 ||
			notice.SessionId != session || notice.AsyncId != uint64(tree)<<32 ||
			notice.Credit != 0 || !bytes.Equal(noticeBody, wantNotice) {
			t.Fatalf("unexpected break header %+v or body %x", notice, noticeBody)
		}
		hdr := wire.NewHeader(wire.CmdOplockBreak)
		hdr.SessionId, hdr.TreeId, hdr.Credit = session, tree, 1
		ack := make([]byte, 24)
		endian.PutUint16(ack, 24)
		ack[2] = 1 // Accept a downgrade from exclusive to level II.
		copy(ack[8:], first[:])
		ackHeader, body := exchange("acknowledge break", append(hdr.Append(nil), ack...), wire.StatusSuccess)
		if !bytes.Equal(body, append([]byte{24}, make([]byte, 23)...)) {
			t.Fatalf("unexpected OPLOCK_BREAK ACK response %x", body)
		}
		t.Logf("repeated opens and oplock downgrade: notice=%x ack=%x acknowledgement flags=0x%x",
			noticeBody, body, ackHeader.Flags)
	}

	const standard = 24
	const pinned = 48
	const statusLockNotGranted uint32 = 0xc0000055
	firstElement := standard
	conflict := statusLockNotGranted
	if !managed {
		// Preserve the pinned Go codec's layout and status in the historical replay.
		lock("standard LOCK layout", first, standard, wire.StatusInvalidParameter, element{0, 10, exclusive})
		lock("standard multi-element LOCK layout", first, standard, wire.StatusInvalidParameter,
			element{0, 10, exclusive}, element{10, 10, exclusive})
		t.Log("pinned Go rejects standard single- and multi-element LOCK bodies")
		firstElement, conflict = pinned, wire.StatusLockConflict
	}

	lock("first shared", first, firstElement, wire.StatusSuccess, element{0, 10, shared})
	lock("overlapping shared", second, firstElement, wire.StatusSuccess, element{5, 10, shared})
	lock("exclusive across both", second, firstElement, conflict, element{4, 8, exclusive})
	lock("exclusive at adjacent boundary", first, firstElement, wire.StatusSuccess, element{15, 5, exclusive})
	lock("shared against exclusive", second, firstElement, conflict, element{19, 2, shared})
	lock("release first shared", first, firstElement, wire.StatusSuccess, element{0, 10, unlock})
	lock("other shared survives", first, firstElement, conflict, element{5, 10, exclusive})
	lock("release second shared", second, firstElement, wire.StatusSuccess, element{5, 10, unlock})
	lock("ordered multi-lock", second, firstElement, wire.StatusSuccess, element{30, 5, exclusive}, element{35, 5, exclusive})
	lock("ordered multi-unlock", second, firstElement, wire.StatusSuccess, element{35, 5, unlock}, element{30, 5, unlock})
	lock("verify both unlocks", first, firstElement, wire.StatusSuccess, element{30, 10, exclusive})
	lock("conflict after first element", second, firstElement, conflict,
		element{40, 5, exclusive}, element{30, 10, exclusive}, element{45, 5, exclusive})
	if managed {
		lock("first acquisition rolled back", first, standard, wire.StatusSuccess, element{40, 5, exclusive})
		lock("acquire a range for multi-unlock", second, standard, wire.StatusSuccess, element{50, 5, exclusive})
		lock("failed multi-unlock", second, standard, wire.StatusRangeNotLocked,
			element{50, 5, unlock}, element{30, 10, unlock})
		lock("failed unlock released the first range", first, standard, wire.StatusSuccess, element{50, 5, exclusive})
		lock("acquire a range that survives the first owner's CLOSE", second, standard, wire.StatusSuccess, element{55, 5, exclusive})
		t.Log("managed rolls back failed acquisition batches and keeps completed unlocks")
	} else {
		lock("first element stayed acquired", first, pinned, conflict, element{40, 5, exclusive})
		t.Log("pinned Go keeps earlier acquisitions after a later conflict")
	}
	lock("last element was not processed", first, firstElement, wire.StatusSuccess, element{45, 5, exclusive})

	closeFile("close owner of exclusive range", first)
	afterClose := conflict
	if managed {
		afterClose = wire.StatusSuccess
	}
	lock("lock after owner close", second, firstElement, afterClose, element{15, 5, exclusive})
	if managed {
		third := open("open while the other owner remains", path, wire.FileOpen, 0, 0)
		lock("other owner's lock survives CLOSE", third, standard, conflict, element{55, 5, exclusive})
		closeFile("close temporary open", third)
	}
	closeFile("close remaining open", second)
	reopened := open("reopen after both close", path, wire.FileOpen, exclusiveOplock, grantedOplock)
	if reopened == first || reopened == second {
		t.Fatal("reopen reused a FileId")
	}
	lock("lock after reopening", reopened, firstElement, afterClose, element{15, 5, exclusive})
	lock("explicit unlock on reopened file", reopened, firstElement, wire.StatusSuccess, element{15, 5, unlock})
	lock("exclusive after explicit unlock", reopened, firstElement, wire.StatusSuccess, element{15, 5, exclusive})
	closeFile("close reopened file", reopened)
	openedAgain := open("request oplock after previous open closes", path, wire.FileOpen, exclusiveOplock, grantedOplock)
	closeFile("close latest open", openedAgain)
	if managed {
		t.Log("managed CLOSE releases the closing owner's byte-range locks")
	} else {
		t.Log("pinned Go retains byte-range locks after CLOSE and reopen in the same tree")
	}

	original := open("keep a range owned in the original tree", path, wire.FileOpen, 0, 0)
	lock("lock in the original tree", original, firstElement, wire.StatusSuccess, element{60, 5, exclusive})
	crossTreeStatus := wire.StatusSuccess
	if managed {
		crossTreeStatus = conflict
	}
	tree = connectTree()
	isolated := open("open in a new tree", path, wire.FileOpen, 0, 0)
	lock("same range in new tree", isolated, firstElement, crossTreeStatus, element{60, 5, exclusive})
	closeFile("close in a new tree", isolated)

	setup, _ := send(buildSessionSetup([]byte{0x60, 0x04, 0xbe, 0xef}))
	if setup.Command != wire.CmdSessionSetup || setup.Status != wire.StatusSuccess ||
		setup.SessionId == 0 || setup.SessionId == session {
		t.Fatalf("unexpected second session response %+v", setup)
	}
	session = setup.SessionId
	tree = connectTree()
	tree = connectTree()
	if tree != firstTree {
		t.Fatalf("second session assigned TreeId %d, want %d", tree, firstTree)
	}
	independent := open("open in a separate session", path, wire.FileOpen, 0, 0)
	lock("same range on the corresponding tree in a separate session", independent, firstElement,
		crossTreeStatus, element{60, 5, exclusive})
	closeFile("close in a separate session", independent)
}
