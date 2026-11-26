package server

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortNegotiationLimits(t *testing.T) {
	offers := []uint16{wire.DialectSMB311, wire.DialectSMB21, wire.DialectSMB302, wire.DialectSMB202, wire.DialectSMB30}
	endian := binary.LittleEndian
	body := make([]byte, 36+2*len(offers))
	endian.PutUint16(body, 36)
	endian.PutUint16(body[2:], uint16(len(offers)))
	endian.PutUint16(body[4:], wire.SigningEnabled)
	for i, dialect := range offers {
		endian.PutUint16(body[36+2*i:], dialect)
	}
	header := wire.NewHeader(wire.CmdNegotiate)
	header.Credit = 1
	request := append(header.Append(nil), body...)

	for _, test := range []struct {
		ceiling         uint16
		credits         uint32
		status          uint32
		selected, grant uint16
	}{
		{wire.DialectSMB202, 1, wire.StatusSuccess, wire.DialectSMB202, 0},
		{wire.DialectSMB21, 24, wire.StatusSuccess, wire.DialectSMB21, 23},
		{wire.DialectSMB30, 8192, wire.StatusSuccess, wire.DialectSMB30, 8191},
		{wire.DialectSMB302, 65535, wire.StatusSuccess, wire.DialectSMB302, 65534},
		{0x0303, 65536, wire.StatusSuccess, wire.DialectSMB302, 65535},
		{wire.DialectSMB311, 65537, wire.StatusSuccess, wire.DialectSMB311, 65535},
		{0xffff, 0xffffffff, wire.StatusSuccess, wire.DialectSMB311, 65535},
		{0x0201, 1, wire.StatusNotSupported, 0, 0},
	} {
		t.Run(fmt.Sprintf("%04x-credits-%d", test.ceiling, test.credits), func(t *testing.T) {
			// Apply the final options after the initial values to check constructor option order.
			endpoint := listenOnLoopback(t,
				WithShares(vfs.NewDiskShare("share", vfs.NewPipeBackend())),
				WithDialect(wire.DialectSMB30), WithMaxCredits(24),
				WithDialect(test.ceiling), WithMaxCredits(test.credits))
			client, err := net.DialTimeout("tcp", endpoint, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}

			fc := transport.NewFramedConn(client)
			mustWrite(t, fc, request)
			reply, packet := readReply(t, fc)
			if reply.Command != wire.CmdNegotiate || reply.Status != test.status || reply.Credit != test.grant {
				t.Fatalf("NEGOTIATE reply command %#x, status %#x, grant %d (want command %#x, status %#x, grant %d)",
					reply.Command, reply.Status, reply.Credit, wire.CmdNegotiate, test.status, test.grant)
			}
			if test.status == wire.StatusSuccess {
				if len(packet) < wire.HeaderSize+6 {
					t.Fatalf("NEGOTIATE response body is too short: %x", packet[wire.HeaderSize:])
				}
				if selected := endian.Uint16(packet[wire.HeaderSize+4:]); selected != test.selected {
					t.Fatalf("selected dialect %#04x, want %#04x", selected, test.selected)
				}
			}
		})
	}
}
