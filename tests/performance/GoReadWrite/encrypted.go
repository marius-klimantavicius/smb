package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	transformHeaderSize = 52
	capEncryption       = 0x00000040
	sessionEncryptData  = 0x0004
)

func (f *benchmarkFile) probeEncrypted(dialect uint16) error {
	setup := f.capture.describeHandshake()
	if setup.dialect != dialect || setup.serverCaps&capEncryption == 0 ||
		setup.sessionFlags != sessionEncryptData || setup.sessionID == 0 {
		return fmt.Errorf("expected dialect %#04x and successful authenticated setup requiring encryption", dialect)
	}

	size := len(f.input)
	offset := f.setPayload(0)
	start := f.capture.position()
	if _, err := f.write(offset); err != nil {
		return err
	}
	// The WRITE request carries the payload and its SMB2 header and body.
	if err := f.capture.checkTransforms(start, setup.sessionID, "WRITE", 64+48+size, 64+16); err != nil {
		return err
	}

	start = f.capture.position()
	if _, err := f.read(offset); err != nil {
		return err
	}
	// The READ response carries the payload. The pinned client's READ request has a one-byte buffer.
	if err := f.capture.checkTransforms(start, setup.sessionID, "READ", 64+48+1, 64+16+size); err != nil {
		return err
	}
	fmt.Printf("probe_size=%d dialect=0x%04x cipher=AES-128-CCM plaintext_readback=match\n", size, dialect)
	return nil
}

type encryptedSetup struct {
	dialect      uint16
	serverCaps   uint32
	sessionFlags uint16
	sessionID    uint64
}

func (c *wireConn) describeHandshake() encryptedSetup {
	c.mu.Lock()
	defer c.mu.Unlock()
	var setup encryptedSetup
	requests := handshakeFrames(c.requests.Bytes(), false, &setup)
	replies := handshakeFrames(c.replies.Bytes(), true, &setup)
	fmt.Printf("handshake_requests=%s handshake_replies=%s negotiated_dialect=0x%04x server_capabilities=0x%08x session_flags=0x%04x\n",
		requests, replies, setup.dialect, setup.serverCaps, setup.sessionFlags)
	return setup
}

func handshakeFrames(stream []byte, reply bool, setup *encryptedSetup) string {
	var observed []string
	for len(stream) > 0 {
		frame, rest, err := splitFrame(stream)
		if err != nil {
			observed = append(observed, "incomplete-frame")
			break
		}
		stream = rest
		if string(frame[:4]) == "\xfdSMB" {
			observed = append(observed, "transform")
			continue
		}
		if string(frame[:4]) != "\xfeSMB" || len(frame) < 64 {
			observed = append(observed, "unknown-frame")
			continue
		}
		command := binary.LittleEndian.Uint16(frame[12:14])
		status := binary.LittleEndian.Uint32(frame[8:12])
		if !reply {
			observed = append(observed, fmt.Sprintf("%04x", command))
			continue
		}
		signed := binary.LittleEndian.Uint32(frame[16:20])&8 != 0
		observed = append(observed, fmt.Sprintf("%04x:0x%08x:signed=%t", command, status, signed))
		if status != 0 {
			continue
		}
		switch {
		case command == 0 && len(frame) >= 92:
			setup.dialect = binary.LittleEndian.Uint16(frame[68:70])
			setup.serverCaps = binary.LittleEndian.Uint32(frame[88:92])
		case command == 1 && len(frame) >= 68:
			setup.sessionFlags = binary.LittleEndian.Uint16(frame[66:68])
			setup.sessionID = binary.LittleEndian.Uint64(frame[40:48])
		}
	}
	return strings.Join(observed, ",")
}

type wirePosition struct{ request, reply int }

func (c *wireConn) position() wirePosition {
	c.mu.Lock()
	defer c.mu.Unlock()
	return wirePosition{c.requests.Len(), c.replies.Len()}
}

func (c *wireConn) checkTransforms(start wirePosition, sessionID uint64, command string, requestSize, replySize int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkTransform(c.requests.Bytes()[start.request:], sessionID, requestSize); err != nil {
		return fmt.Errorf("%s request: %w", command, err)
	}
	if err := checkTransform(c.replies.Bytes()[start.reply:], sessionID, replySize); err != nil {
		return fmt.Errorf("%s reply: %w", command, err)
	}
	fmt.Printf("command=%s request=fd534d42 reply=fd534d42 request_original_bytes=%d reply_original_bytes=%d flags=0x0001 session_id_match=true\n",
		command, requestSize, replySize)
	return nil
}

func checkTransform(stream []byte, sessionID uint64, originalSize int) error {
	frame, rest, err := splitFrame(stream)
	if err != nil {
		return err
	}
	if len(rest) != 0 || len(frame) < transformHeaderSize || string(frame[:4]) != "\xfdSMB" {
		return fmt.Errorf("expected exactly one SMB encryption transform")
	}
	if len(frame) != transformHeaderSize+originalSize || binary.LittleEndian.Uint32(frame[36:40]) != uint32(originalSize) {
		return fmt.Errorf("transform frame length %d and original length %d, expected %d and %d",
			len(frame), binary.LittleEndian.Uint32(frame[36:40]), transformHeaderSize+originalSize, originalSize)
	}
	if binary.LittleEndian.Uint16(frame[40:42]) != 0 || binary.LittleEndian.Uint16(frame[42:44]) != 1 ||
		binary.LittleEndian.Uint64(frame[44:52]) != sessionID {
		return fmt.Errorf("unexpected transform reserved field, flags, or session ID")
	}
	return nil
}

func splitFrame(stream []byte) (frame, rest []byte, err error) {
	if len(stream) < 4 {
		return nil, nil, fmt.Errorf("missing Direct-TCP header")
	}
	length := int(binary.BigEndian.Uint32(stream[:4]))
	if stream[0] != 0 || length < 4 || length > len(stream)-4 {
		return nil, nil, fmt.Errorf("invalid Direct-TCP length %d", length)
	}
	return stream[4 : 4+length], stream[4+length:], nil
}
