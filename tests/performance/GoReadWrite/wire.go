package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
)

// The probe records one connection separately from the timed cases.
type wireConn struct {
	net.Conn
	mu       sync.Mutex
	requests bytes.Buffer
	replies  bytes.Buffer
}

func (c *wireConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.requests.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.replies.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *wireConn) check(size int, requireSigning bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	request, err := inspectFrames(c.requests.Bytes(), size, false)
	if err != nil {
		return fmt.Errorf("inspect SMB requests: %w", err)
	}
	reply, err := inspectFrames(c.replies.Bytes(), size, true)
	if err != nil {
		return fmt.Errorf("inspect SMB replies: %w", err)
	}
	clientMode := uint16(1)
	if requireSigning {
		clientMode = 2
	}
	if request.securityMode != clientMode || reply.securityMode != 1 || reply.dialect != 0x0302 {
		return fmt.Errorf("unexpected negotiate: client mode %#04x, server mode %#04x, SMB dialect %#04x",
			request.securityMode, reply.securityMode, reply.dialect)
	}
	if !reply.authenticated {
		return fmt.Errorf("no successful authenticated, unencrypted session setup reply")
	}
	fmt.Printf("probe_size=%d dialect=0x%04x client_security_mode=0x%04x server_security_mode=0x%04x session_flags=0x%04x signed_read_requests=%d signed_read_replies=%d signed_write_requests=%d signed_write_replies=%d\n",
		size, reply.dialect, request.securityMode, reply.securityMode, reply.sessionFlags,
		request.reads, reply.reads, request.writes, reply.writes)
	return nil
}

type wireFacts struct {
	securityMode  uint16
	dialect       uint16
	sessionFlags  uint16
	authenticated bool
	reads, writes int
}

func inspectFrames(stream []byte, size int, reply bool) (facts wireFacts, err error) {
	const (
		negotiate    = 0x0000
		sessionSetup = 0x0001
		read         = 0x0008
		write        = 0x0009
		flagSigned   = 0x00000008
		headerSize   = 64
	)

	for len(stream) != 0 {
		if len(stream) < 4 {
			return facts, fmt.Errorf("truncated Direct-TCP header")
		}
		length := int(binary.BigEndian.Uint32(stream[:4]))
		if stream[0] != 0 || length < headerSize || length > len(stream)-4 {
			return facts, fmt.Errorf("invalid Direct-TCP length %d", length)
		}
		frame := stream[4 : 4+length]
		stream = stream[4+length:]
		if string(frame[:4]) != "\xfeSMB" || binary.LittleEndian.Uint32(frame[20:24]) != 0 {
			return facts, fmt.Errorf("expected one unencrypted SMB2 message per frame")
		}

		command := binary.LittleEndian.Uint16(frame[12:14])
		status := binary.LittleEndian.Uint32(frame[8:12])
		if length < headerSize+8 {
			return facts, fmt.Errorf("truncated SMB2 command %#04x", command)
		}
		body := frame[headerSize:]
		switch command {
		case negotiate:
			if reply {
				facts.securityMode = binary.LittleEndian.Uint16(body[2:4])
				facts.dialect = binary.LittleEndian.Uint16(body[4:6])
			} else {
				facts.securityMode = binary.LittleEndian.Uint16(body[4:6])
			}
		case sessionSetup:
			if reply && status == 0 {
				facts.sessionFlags = binary.LittleEndian.Uint16(body[2:4])
				// Guest, null, and encryption-required are bits 0, 1, and 2.
				facts.authenticated = facts.sessionFlags&7 == 0
			}
		case read, write:
			flags := binary.LittleEndian.Uint32(frame[16:20])
			var emptySignature [16]byte
			if flags&flagSigned == 0 || bytes.Equal(frame[48:64], emptySignature[:]) {
				return facts, fmt.Errorf("unsigned SMB2 command %#04x", command)
			}
			if length := binary.LittleEndian.Uint32(body[4:8]); int(length) != size {
				return facts, fmt.Errorf("SMB2 command %#04x carried length %d, expected %d", command, length, size)
			}
			if command == read {
				facts.reads++
			} else {
				facts.writes++
			}
		}
	}
	if facts.reads != 1 || facts.writes != 1 {
		return facts, fmt.Errorf("expected one READ and one WRITE, got %d and %d", facts.reads, facts.writes)
	}
	return facts, nil
}
