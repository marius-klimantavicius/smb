// Run with the standalone file I/O oracles in go-smb2 v1.1.0.
package main

import (
	"encoding/binary"
	"io"
	"io/fs"
	"net"
	"os"
	"testing"

	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestDirectoryAdapterCopyDispatch(t *testing.T) {
	for _, mode := range []string{"dirfs-source-readfrom", "dirfs-source-writeto", "dirfs-source-iocopy", "share-readfrom", "dirfs-target-writeto"} {
		t.Run(mode, func(t *testing.T) {
			dirfsTarget := mode == "dirfs-target-writeto"
			buffered := mode == "dirfs-source-readfrom" || dirfsTarget
			share := mountOffsetPeer(t, func(server net.Conn) {
				source := serveOpen(server)
				now := &w.Filetime{}
				destination := &w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}
				reply(server, receive(server, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
					FileId: destination, CreationTime: now, LastAccessTime: now,
					LastWriteTime: now, ChangeTime: now,
				})

				if buffered {
					serveResultRead(server, source, 0, 2, "ab", 0)
					if dirfsTarget {
						serveResultWrite(server, destination, 3, "ab", 0, erref.STATUS_ACCESS_DENIED)
					} else {
						serveResultWrite(server, destination, 3, "ab", 2, 0)
						serveResultRead(server, source, 2, 2, "", erref.STATUS_END_OF_FILE)
					}
				} else {
					packet := receive(server, w.SMB2_IOCTL)
					req := w.IoctlRequestDecoder(packet.Data())
					if req.CtlCode() != w.FSCTL_SRV_REQUEST_RESUME_KEY || *req.FileId().Decode() != *source {
						panic("expected source resume key")
					}
					reply(server, packet, 1, 0, &w.IoctlResponse{
						CtlCode: req.CtlCode(), FileId: source, Flags: 1, Input: offsetReply{}, Output: make(offsetReply, 28),
					})
					packet = receive(server, w.SMB2_QUERY_INFO)
					q := w.QueryInfoRequestDecoder(packet.Data())
					if q.FileInfoClass() != w.FileStandardInformation || *q.FileId().Decode() != *source {
						panic("expected source file length query")
					}
					info := make(offsetReply, 24)
					binary.LittleEndian.PutUint64(info[8:], 2)
					reply(server, packet, 1, 0, &w.QueryInfoResponse{Output: info})
					packet = receive(server, w.SMB2_IOCTL)
					req = w.IoctlRequestDecoder(packet.Data())
					input := packet[req.InputOffset():][:req.InputCount()]
					if req.CtlCode() != w.FSCTL_SRV_COPYCHUNK || *req.FileId().Decode() != *destination ||
						binary.LittleEndian.Uint64(input[32:]) != 0 || binary.LittleEndian.Uint64(input[40:]) != 3 ||
						binary.LittleEndian.Uint32(input[48:]) != 2 {
						panic("expected destination copy chunk 0=>3, 2 bytes")
					}
					counts := make(offsetReply, 12)
					binary.LittleEndian.PutUint32(counts, 1)
					binary.LittleEndian.PutUint32(counts[4:], 2)
					binary.LittleEndian.PutUint32(counts[8:], 2)
					reply(server, packet, 1, 0, &w.IoctlResponse{
						CtlCode: req.CtlCode(), FileId: destination, Flags: 1, Input: offsetReply{}, Output: counts,
					})
				}
				serveCloseHandle(server, destination, 0)
				serveCloseHandle(server, source, 0)
			})
			var source fs.File
			var err error
			if mode == "share-readfrom" || dirfsTarget {
				source, err = share.Open("root/source")
			} else {
				source, err = share.DirFS("root").Open("source")
			}
			check(err)
			var destination fs.File
			if dirfsTarget {
				destination, err = share.DirFS("root").Open("destination")
			} else {
				destination, err = share.OpenFile("destination", os.O_RDWR, 0666)
			}
			check(err)
			_, err = destination.(io.Seeker).Seek(3, io.SeekStart)
			check(err)

			var n int64
			switch mode {
			case "dirfs-source-iocopy":
				n, err = io.Copy(destination.(io.Writer), source)
			case "dirfs-source-writeto", "dirfs-target-writeto":
				n, err = source.(io.WriterTo).WriteTo(destination.(io.Writer))
			default:
				n, err = destination.(io.ReaderFrom).ReadFrom(source)
			}

			wantDestination, wantCount := int64(3), int64(2)
			commands := "resume key, query length, copy chunk"
			if dirfsTarget {
				wantDestination, wantCount = 2, 0
				commands = "read, denied write"
				pathError, ok := err.(*os.PathError)
				if !ok || pathError.Op != "write" || pathError.Path != `root\destination` || pathError.Err != os.ErrPermission {
					t.Fatalf("copy error = %v, want a write path error with permission denied", err)
				}
			} else {
				check(err)
				if buffered {
					wantDestination = 5
					commands = "read, write, EOF read"
				}
			}
			if n != wantCount {
				t.Fatalf("copied %d, want %d", n, wantCount)
			}
			if position, err := destination.(io.Seeker).Seek(0, io.SeekCurrent); err != nil || position != wantDestination {
				t.Fatalf("destination position = %d, %v; want %d", position, err, wantDestination)
			}
			if position, err := source.(io.Seeker).Seek(0, io.SeekCurrent); err != nil || position != 2 {
				t.Fatalf("source position = %d, %v", position, err)
			}
			check(destination.Close())
			check(source.Close())
			t.Logf("%s, copied %d, positions source=2 destination=%d", commands, n, wantDestination)
		})
	}
}
