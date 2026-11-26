package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortDefaultListenerLogging(t *testing.T) {
	const child = "SMB_PORT_DEFAULT_LOG_CHILD"
	if os.Getenv(child) == "1" {
		server, err := New(WithAddr("127.0.0.1:0"), WithShares(vfs.NewDiskShare("share", vfs.NewPipeBackend())))
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
		if err := server.ListenAndServe(ctx); err != nil {
			t.Fatal(err)
		}
		return
	}

	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPortDefaultListenerLogging$")
	cmd.Env = append(os.Environ(), child+"=1")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			stop()
			_ = cmd.Wait()
		}
	}()

	output := bufio.NewReader(stderr)
	line, err := output.ReadString('\n')
	pattern := regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} INFO smb server listening addr=(127\.0\.0\.1:[1-9]\d*)\n$`)
	match := pattern.FindStringSubmatch(line)
	if err != nil || match == nil {
		t.Fatalf("default stderr startup = %q, %v", line, err)
	}
	sendPortLoggingFrame(t, match[1], nil)
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	rest, readErr := io.ReadAll(output)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("listener exit: %v, stdout = %q, stderr = %q", err, stdout.String(), rest)
	}
	if readErr != nil || len(rest) != 0 || strings.Contains(stdout.String(), "smb server listening") ||
		strings.Contains(stdout.String(), "read error") {
		t.Fatalf("after stop: stdout = %q, stderr = %q, read error = %v", stdout.String(), rest, readErr)
	}
}

type portListenerLog struct {
	slog.Handler
	listening chan string
}

func (h portListenerLog) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == "smb server listening" {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key == "addr" {
				h.listening <- attr.Value.String()
			}
			return true
		})
	}
	return h.Handler.Handle(ctx, record)
}

func TestPortListenerLogging(t *testing.T) {
	if port, err := net.LookupPort("tcp", "HTTP"); port != 80 || err != nil {
		t.Fatalf("HTTP = %d, %v", port, err)
	}

	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		t.Run(level.String(), func(t *testing.T) {
			var output, fallback bytes.Buffer
			listening := make(chan string, 1)
			handler := slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: level})
			logger := slog.New(portListenerLog{Handler: handler, listening: listening})
			opts := []Option{WithAddr("[127.0.0.1]:"), WithShares(vfs.NewDiskShare("share", vfs.NewPipeBackend()))}
			previous := slog.Default()
			writer, flags := log.Writer(), log.Flags()
			t.Cleanup(func() {
				slog.SetDefault(previous)
				log.SetOutput(writer)
				log.SetFlags(flags)
			})
			if level == slog.LevelInfo {
				slog.SetDefault(logger)
			} else {
				log.SetOutput(&fallback)
				opts = append(opts, WithLogger(logger))
			}
			server, err := New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- server.ListenAndServe(ctx) }()
			var addr string
			select {
			case addr = <-listening:
			case err := <-done:
				t.Fatalf("listener exited at startup: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			sendPortLoggingFrame(t, addr, nil)
			malformed := make([]byte, 4+wire.HeaderSize)
			malformed[3] = wire.HeaderSize
			sendPortLoggingFrame(t, addr, malformed)
			sendPortLoggingFrame(t, addr, []byte{0, 0, 0, 4, 0xfd, 'S', 'M', 'B'})
			sendPortLoggingFrame(t, addr, []byte{0, 0})
			stop()
			if err := <-done; err != nil {
				t.Fatal(err)
			}

			messages := []string{"smb server listening"}
			if level == slog.LevelDebug {
				messages = append(messages, "read error", "bad header in compound", "read error", "decrypt error", "read error")
			}
			decoder := json.NewDecoder(&output)
			for index, message := range messages {
				var entry map[string]any
				err := decoder.Decode(&entry)
				if err != nil || entry["msg"] != message {
					t.Fatalf("record %d = %v, %v; want %q", index, entry, err, message)
				}
				if index == 0 && (entry["addr"] != addr || entry["err"] != nil || entry["level"] != "INFO") ||
					index > 0 && (entry["addr"] != nil || entry["err"] == nil || entry["level"] != "DEBUG") {
					t.Fatalf("record %d has unexpected level or attributes: %v", index, entry)
				}
				if index == 1 && entry["err"] != "transport: read frame header: EOF" {
					t.Fatalf("clean disconnect has unexpected error: %v", entry)
				}
				if index == 5 && entry["err"] != "transport: read frame header: unexpected EOF" {
					t.Fatalf("partial-frame read has unexpected error: %v", entry)
				}
			}
			var extra map[string]any
			if err := decoder.Decode(&extra); err != io.EOF {
				t.Fatalf("unexpected extra record: %v, %v", extra, err)
			}
			if fallback.Len() != 0 {
				t.Fatalf("unexpected default logger output: %q", fallback.String())
			}
		})
	}
}

func sendPortLoggingFrame(t *testing.T, addr string, data []byte) {
	t.Helper()
	socket, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if err := socket.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 {
		if _, err := socket.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := socket.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := socket.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after close-write: %v", err)
	}
}
