# Direct-TCP stream call fixtures

Run the managed checks with `dotnet run --project tests/Smb.Transport.Tests -c Release`.

Copy `server/port_stream_test.go` into `smb/transport` in a writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. Copy `client/port_stream_test.go` into the root of a writable checkout of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`.

```sh
# Server checkout
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortStreamCalls$' -v ./smb/transport
# Client checkout with Go 1.22.2
go test -count=1 -run '^TestPortStreamCalls$' -v .
```

Both references call the wrapped connection for the header and body separately. The server rejects an empty write before invoking the connection. The client invokes the body callback even when the body is empty. The managed caller-supplied stream path preserves those calls. For a managed segmented payload, it writes the header and then each nonempty body segment. Socket transports and exact `NetworkStream` instances retain small-frame batching because there is no wrapper callback to observe the split. These paths emit the same frame bytes.

A custom Go connection can report a short successful write even though Go's `io.Writer` contract requires an error when the count is short. This fixture reports two bytes written for both the header and body. The pinned server ignores both counts and reports success. The pinned client reports six bytes, which is the body count plus four. .NET `Stream.WriteAsync` completes successfully for the supplied buffer or throws. The managed transport's success count uses the full header and body lengths.

Short successful reads from an ordinary byte stream build complete frames in both ports. A zero-length frame arrives before clean EOF as its own frame. The Go server obtains a writable slice that it reuses on a subsequent read. The managed reader leases its frame data through disposal. A caller that needs to retain payload bytes beyond a frame can make a copy while the frame is alive. A queued managed write can be canceled before it reaches the stream without interrupting an active write or later writes. The Go framer methods have no per-operation cancellation parameter.

Both Go fixtures leave a complete five-byte second frame in the wrapped connection after reading the preceding frame. They also read all five bytes directly from the connection after an empty frame. With `leaveOpen: true`, the managed `Stream` and `Socket` readers cap underlying reads at the current frame boundary. The tests read the same five-byte frame from the underlying nonseekable stream or TCP connection after disposing the transport. The nonseekable fixture covers an empty frame and fragmented bodies through 128 KiB plus three bytes. A canceled managed read can resume a partial frame before handoff. An owned socket uses its regular buffered reader. A caller-owned `PipeReader` kept open after a complete frame retains the following buffered bytes in the pipe.

## Managed write measurements

Run `dotnet run --project tests/Smb.Transport.Tests -c Release -- --measure-copies` to observe write counts and copies at the stream and pipe boundaries. The prior build used revision `7420a00`.

| Caller stream payload | Prior copied bytes | Current copied bytes | Prior write calls | Current write calls |
| --- | ---: | ---: | ---: | ---: |
| 256 B | 256 | 0 | 1 | 2 |
| 128 KiB | 0 | 0 | 2 | 2 |

A separate warmed Release check wrote each frame to a supplied stream that completes writes synchronously and discards their contents. Both builds allocated 0 bytes per frame with the default token and 224 bytes per frame with a caller token at both payload sizes. The copy harness still reports zero copied payload bytes for the 768 B of coalesced pipe reads and 4096 copied bytes for the fragmented 4096 B pipe read.

On Linux with .NET 10.0.14, a loopback check verified a 260-byte Direct-TCP wire frame for a 256-byte payload. A syscall count with `strace -f -c -e trace=sendto,sendmsg` measured one `sendto` in each build with the `Socket` overload and with an exact `NetworkStream` supplied to the `Stream` overload. The managed suite also uses a `NetworkStream` subclass on loopback to verify the separate calls delivered to an override.
