using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using Smb.Transport;

public sealed class TransportTests
{
    [Fact(DisplayName = "Writable pipe frame isolates caller-supplied storage", Timeout = 10000)]
    public static Task WritablePipeFrameIsolatesCallerSuppliedStorage() => WritablePipeFrame(segmented: false);

    [Fact(DisplayName = "Writable segmented frame copies the payload once", Timeout = 10000)]
    public static Task WritableSegmentedFrameCopiesThePayloadOnce() => WritablePipeFrame(segmented: true);

    [Fact(DisplayName = "Buffered frame after a borrowed body with the writer open", Timeout = 10000)]
    public static Task BufferedFrameAfterABorrowedBodyWithTheWriterOpen() => BufferedNextFrame(splitBody: false);

    [Fact(DisplayName = "Buffered frame after an assembled body with the writer open", Timeout = 10000)]
    public static Task BufferedFrameAfterAnAssembledBodyWithTheWriterOpen() => BufferedNextFrame(splitBody: true);

    [Fact(DisplayName = "Borrowed pipe frames advance only through disposal", Timeout = 10000)]
    public static Task BorrowedPipeFramesAdvanceOnlyThroughDisposal() => PipeReadPositions(fragmented: false);

    [Fact(DisplayName = "Assembled pipe frames advance only through their received bytes", Timeout = 10000)]
    public static Task AssembledPipeFramesAdvanceOnlyThroughTheirReceivedBytes() => PipeReadPositions(fragmented: true);

    [Fact(DisplayName = "Owned stream write failures preserve the accepted prefix", Timeout = 10000)]
    public static Task OwnedStreamWriteFailuresPreserveTheAcceptedPrefix() => StreamWriteErrors(leaveOpen: false);

    [Fact(DisplayName = "Borrowed stream write failures preserve the accepted prefix", Timeout = 10000)]
    public static Task BorrowedStreamWriteFailuresPreserveTheAcceptedPrefix() => StreamWriteErrors(leaveOpen: true);

    [Fact(DisplayName = "Socket half-close", Timeout = 10000)]
    public static Task DirectSocketHalfClose() => SocketHalfClose(useStream: false);

    [Fact(DisplayName = "Unwrapped NetworkStream half-close", Timeout = 10000)]
    public static Task UnwrappedNetworkStreamHalfClose() => SocketHalfClose(useStream: true);

    [Fact(DisplayName = "NetworkStream overrides observe the split writes", Timeout = 10000)]
    public static Task NetworkStreamOverridesObserveTheSplitWrites() => SocketHalfClose(useStream: true, observeWrites: true);

    [Fact(DisplayName = "Leave-open TCP sockets preserve the following frame", Timeout = 10000)]
    public static Task LeaveOpenTCPSocketsPreserveTheFollowingFrame() => LeaveOpenSocketHandoff(useStream: false);

    [Fact(DisplayName = "Leave-open TCP streams preserve the following frame", Timeout = 10000)]
    public static Task LeaveOpenTCPStreamsPreserveTheFollowingFrame() => LeaveOpenSocketHandoff(useStream: true);

    [Fact(DisplayName = "Coalesced and empty frames", Timeout = 10000)]
    public static async Task CoalescedFrames()
    {
        var input = new Pipe();
        await using var connection = new DirectTcpConnection(input.Reader, new Pipe().Writer, DirectTcpRole.Server);
        await input.Writer.WriteAsync(new byte[] { 0, 0, 0, 2, 1, 2, 0, 0, 0, 0, 0, 0, 0, 1, 3 });
        await input.Writer.CompleteAsync();

        using (var frame = (await connection.ReadMessageAsync())!)
        {
            Equal(frame.Payload, 1, 2);
            await Throws<InvalidOperationException>(() => connection.ReadMessageAsync().AsTask());
        }
        using (var frame = (await connection.ReadMessageAsync())!)
        {
            Equal(frame.Payload);
            Check(frame.GetWritablePayloadMemory().IsEmpty);
        }
        using (var frame = (await connection.ReadMessageAsync())!)
            Equal(frame.Payload, 3);
        Check(await connection.ReadMessageAsync() is null);
    }

    [Fact(DisplayName = "Writable stream frame borrows the payload slice", Timeout = 10000)]
    public static async Task WritableStreamFrame()
    {
        byte[] bytes = [0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4];
        await using var connection = new DirectTcpConnection(new MemoryStream(bytes), DirectTcpRole.Server);
        using var first = await connection.ReadRequiredMessageAsync();
        var original = first.GetPayloadMemory();
        var writable = first.GetWritablePayloadMemory();
        Check(original.Equals(writable));
        EditFrame(first, writable);
        Check(bytes.AsSpan(4, 3).SequenceEqual(new byte[] { 1, 2, 3 }));
        first.Dispose();
        await Throws<ObjectDisposedException>(() => Task.FromResult(first.GetWritablePayloadMemory()));

        using var next = await connection.ReadRequiredMessageAsync();
        Equal(next.Payload, 4);
    }

    [Fact(DisplayName = "Stream short reads preserve empty frames and clean EOF", Timeout = 10000)]
    public static async Task StreamReads()
    {
        byte[] bytes = [0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4];
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        {
            await using var stream = new ShortReadStream(bytes);
            await using var connection = new DirectTcpConnection(stream, role, leaveOpen: true);
            using (var empty = await connection.ReadRequiredMessageAsync())
                Check(empty.Payload.IsEmpty);
            using (var first = await connection.ReadRequiredMessageAsync())
                Equal(first.Payload, 1, 2, 3);
            using (var second = await connection.ReadRequiredMessageAsync())
                Equal(second.Payload, 4);
            Check(await connection.ReadMessageAsync() is null);
            await connection.DisposeAsync();
            Check(stream.CanRead && ReferenceEquals(connection.UnderlyingStream, stream));
        }
    }

    [Fact(DisplayName = "Caller-buffer reads preserve frame boundaries and unused storage", Timeout = 10000)]
    public static async Task CallerBufferReads()
    {
        byte[] bytes = [0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 1, 5];
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        foreach (var leaveOpen in new[] { false, true })
        {
            await using Stream stream = leaveOpen ? new ShortReadStream(bytes) : new MemoryStream(bytes);
            await using var connection = new DirectTcpConnection(stream, role, leaveOpen);
            byte[] storage = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
            var destination = storage.AsMemory(1, 4);

            for (var i = 0; i < 2; i++)
            {
                var tooSmall = await Throws<ArgumentException>(() => connection.ReadMessageIntoAsync(destination[..2]).AsTask());
                Check(tooSmall.ParamName == "destination" && storage.AsSpan().IndexOfAnyExcept((byte)0xff) == -1);
            }
            Check(await connection.ReadMessageIntoAsync(destination) == 3);
            Check(storage.AsSpan().SequenceEqual(new byte[] { 0xff, 1, 2, 3, 0xff, 0xff }));
            Check(await connection.ReadMessageIntoAsync(destination) == 0);
            Check(storage.AsSpan().SequenceEqual(new byte[] { 0xff, 1, 2, 3, 0xff, 0xff }));

            await Throws<ArgumentException>(() => connection.ReadMessageIntoAsync(Memory<byte>.Empty).AsTask());
            using (var frame = await connection.ReadRequiredMessageAsync())
            {
                Equal(frame.Payload, 4);
                await Throws<InvalidOperationException>(() => connection.ReadMessageIntoAsync(destination).AsTask());
            }
            Check(await connection.ReadMessageIntoAsync(destination) == 1);
            Check(storage.AsSpan().SequenceEqual(new byte[] { 0xff, 5, 2, 3, 0xff, 0xff }));
            Check(await connection.ReadMessageAsync() is null);
        }
    }

    [Fact(DisplayName = "Caller-buffer reads retain received payload bytes at EOF", Timeout = 10000)]
    public static async Task CallerBufferEndOfStream()
    {
        (byte[] Input, string Part, bool NoBytesInPart, byte[] Prefix)[] cases =
        [
            ([], "header", true, []),
            ([0, 0, 0], "header", false, []),
            ([0, 0, 0, 4], "body", true, []),
            ([0, 0, 0, 4, 1, 2, 3], "body", false, [1, 2, 3]),
        ];
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        foreach (var (input, part, noBytesInPart, prefix) in cases)
        {
            await using var stream = new ShortReadStream(input);
            await using var connection = new DirectTcpConnection(stream, role, leaveOpen: true);
            byte[] storage = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
            var error = await Throws<EndOfStreamException>(() => connection.ReadMessageIntoAsync(storage.AsMemory(1, 4)).AsTask());
            Check(error.GetType() == (noBytesInPart ? typeof(DirectTcpEndOfStreamException) : typeof(EndOfStreamException)));
            var context = role == DirectTcpRole.Server ? $"transport: read frame {part}: " : "";
            Check(error.Message == context + (noBytesInPart ? "EOF" : "unexpected EOF"));
            Check(storage.AsSpan(1, prefix.Length).SequenceEqual(prefix));
            Check(storage[0] == 0xff && storage.AsSpan(1 + prefix.Length).IndexOfAnyExcept((byte)0xff) == -1);
            Check(await connection.ReadMessageAsync() is null);
        }
    }

    [Fact(DisplayName = "Caller-buffer read resumes after a stream timeout", Timeout = 10000)]
    public static async Task TimedOutCallerBufferRead()
    {
        var timeout = new TimeoutException("temporary read timeout");
        var interrupted = false;
        await using var stream = new ShortReadStream([0, 0, 0, 3, 1, 2, 3])
        {
            BeforeRead = (position, _) =>
            {
                if (position != 6 || interrupted)
                    return ValueTask.CompletedTask;
                interrupted = true;
                return ValueTask.FromException(timeout);
            },
        };
        await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen: true);
        byte[] original = [0xff, 0xff, 0xff];
        Check(ReferenceEquals(timeout, await Throws<TimeoutException>(() => connection.ReadMessageIntoAsync(original).AsTask())));
        Check(original.AsSpan().SequenceEqual(new byte[] { 1, 2, 0xff }));
        original.AsSpan().Clear();
        byte[] replacement = [0xff, 0xff, 0xff];
        Check(await connection.ReadMessageIntoAsync(replacement) == 3);
        Check(replacement.AsSpan().SequenceEqual(new byte[] { 1, 2, 3 }));
    }

    [Fact(DisplayName = "Canceled caller-buffer and lease reads resume in either mode", Timeout = 10000)]
    public static async Task CanceledCallerBufferReads()
    {
        foreach (var (startWithLease, retryWithLease) in new[] { (false, false), (false, true), (true, false) })
        {
            var paused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var stream = new ShortReadStream([0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4])
            {
                BeforeRead = (position, token) =>
                {
                    if (position != 6 || paused.Task.IsCompleted)
                        return ValueTask.CompletedTask;
                    paused.SetResult();
                    return new ValueTask(Task.Delay(Timeout.InfiniteTimeSpan, token));
                },
            };
            await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen: true);
            using var cancellation = new CancellationTokenSource();
            var original = new byte[3];
            Task read = startWithLease
                ? connection.ReadRequiredMessageAsync(cancellation.Token).AsTask()
                : connection.ReadMessageIntoAsync(original, cancellation.Token).AsTask();
            await paused.Task;
            await Throws<InvalidOperationException>(() => connection.ReadMessageIntoAsync(original).AsTask());
            await cancellation.CancelAsync();
            await Throws<OperationCanceledException>(() => read);
            if (!startWithLease)
                Check(original.AsSpan().SequenceEqual(new byte[] { 1, 2, 0 }));
            original.AsSpan().Fill(0xff);

            if (retryWithLease)
            {
                using var frame = await connection.ReadRequiredMessageAsync();
                Equal(frame.Payload, 1, 2, 3);
            }
            else
            {
                var replacement = new byte[3];
                await Throws<OperationCanceledException>(() => connection.ReadMessageIntoAsync(replacement, cancellation.Token).AsTask());
                await Throws<ArgumentException>(() => connection.ReadMessageIntoAsync(replacement.AsMemory(0, 2)).AsTask());
                Check(replacement.AsSpan().IndexOfAnyExcept((byte)0) == -1);
                Check(await connection.ReadMessageIntoAsync(replacement) == 3);
                Check(replacement.AsSpan().SequenceEqual(new byte[] { 1, 2, 3 }));
            }
            Check(original.AsSpan().IndexOfAnyExcept((byte)0xff) == -1);

            await connection.DisposeAsync();
            var following = new byte[5];
            await stream.ReadExactlyAsync(following);
            Check(following.AsSpan().SequenceEqual(new byte[] { 0, 0, 0, 1, 4 }));
        }
    }

    [Fact(DisplayName = "Fragmented frame with slow consumer and a small pipe threshold", Timeout = 10000)]
    public static async Task FragmentedFrame()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 2, resumeWriterThreshold: 1, minimumSegmentSize: 16));
        await using var receiver = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var payload = new byte[513];
        new Random(4817).NextBytes(payload);

        var send = SendInFragments();
        using var frame = (await receiver.ReadMessageAsync())!;
        Equal(frame.Payload, payload);
        await send;

        async Task SendInFragments()
        {
            await pipe.Writer.WriteAsync(new byte[] { 0, 0 });
            await pipe.Writer.WriteAsync(new byte[] { 2, 1 });
            for (var offset = 0; offset < payload.Length; offset += 7)
            {
                await pipe.Writer.WriteAsync(payload.AsMemory(offset, Math.Min(7, payload.Length - offset)));
                await Task.Yield();
            }
            await pipe.Writer.CompleteAsync();
        }
    }

    [Fact(DisplayName = "Large frame round trip with pipe backpressure", Timeout = 10000)]
    public static async Task LargeRoundTrip()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 2048, resumeWriterThreshold: 1024));
        await using var sender = new DirectTcpConnection(new Pipe().Reader, pipe.Writer, DirectTcpRole.Client);
        await using var receiver = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var payload = new byte[128 * 1024 + 27];
        new Random(31).NextBytes(payload);
        var send = sender.WriteMessageAsync(payload).AsTask();
        Check(!send.IsCompleted);
        using var frame = (await receiver.ReadMessageAsync())!;
        Equal(frame.Payload, payload);
        Check(await send == payload.Length + DirectTcpConnection.HeaderLength);
    }

    [Fact(DisplayName = "Pipe buffers stay leased until the frame is disposed", Timeout = 10000)]
    public static async Task FrameLease()
    {
        using var pool = new TrackingMemoryPool();
        var pipe = new Pipe(new PipeOptions(pool, pauseWriterThreshold: 4, resumeWriterThreshold: 2,
            minimumSegmentSize: 16));
        await using var receiver = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var send = pipe.Writer.WriteAsync(new byte[] { 0, 0, 0, 2, 8, 9 }).AsTask();
        using var frame = (await receiver.ReadMessageAsync())!;
        Check(!send.IsCompleted);
        Check(pool.Outstanding == 1);
        Equal(frame.Payload, 8, 9);
        frame.Dispose();
        await send;
        await pipe.Writer.CompleteAsync();
        Check(await receiver.ReadMessageAsync() is null);
        await receiver.DisposeAsync();
        Check(pool.Outstanding == 0);
    }

    [Fact(DisplayName = "Cancellation during header and body reads", Timeout = 10000)]
    public static async Task CanceledReads()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        await using var connection = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Client);

        await CancelAfterConsumption([0, 0]);
        await CancelAfterConsumption([0, 2, 5]);

        var read = connection.ReadMessageAsync().AsTask();
        var write = pipe.Writer.WriteAsync(new byte[] { 9 }).AsTask();
        using (var frame = (await read)!)
            Equal(frame.Payload, 5, 9);
        await write;
        await pipe.Writer.CompleteAsync();

        async Task CancelAfterConsumption(byte[] bytes)
        {
            using var cancellation = new CancellationTokenSource();
            var read = connection.ReadMessageAsync(cancellation.Token).AsTask();
            await pipe.Writer.WriteAsync(bytes);
            await cancellation.CancelAsync();
            await Throws<OperationCanceledException>(() => read);
        }
    }

    [Fact(DisplayName = "Leave-open stream reads resume after header and body cancellation", Timeout = 10000)]
    public static async Task CanceledLeaveOpenReads()
    {
        byte[] following = [0, 0, 0, 1, 9];
        byte[] input = [0, 0, 0, 3, 1, 2, 3, .. following];
        var pauseAt = 2;
        var paused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var stream = new ShortReadStream(input)
        {
            BeforeRead = (position, token) =>
            {
                if (position != pauseAt)
                    return ValueTask.CompletedTask;
                paused.SetResult();
                return new ValueTask(Task.Delay(Timeout.InfiniteTimeSpan, token));
            },
        };
        await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Server, leaveOpen: true);

        await CancelPausedRead();
        pauseAt = 6;
        paused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await CancelPausedRead();

        pauseAt = -1;
        using (var frame = await connection.ReadRequiredMessageAsync())
            Equal(frame.Payload, 1, 2, 3);
        await connection.DisposeAsync();
        var remaining = new byte[following.Length];
        await stream.ReadExactlyAsync(remaining);
        Check(remaining.AsSpan().SequenceEqual(following));

        async Task CancelPausedRead()
        {
            using var cancellation = new CancellationTokenSource();
            var read = connection.ReadRequiredMessageAsync(cancellation.Token).AsTask();
            await paused.Task;
            await cancellation.CancelAsync();
            await Throws<OperationCanceledException>(() => read);
        }
    }

    [Fact(DisplayName = "Cancellation during a blocked write", Timeout = 10000)]
    public static async Task CanceledWrite()
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        await using var connection = new DirectTcpConnection(new Pipe().Reader, pipe.Writer, DirectTcpRole.Client);
        using var cancellation = new CancellationTokenSource();
        var write = connection.WriteMessageAsync(new byte[] { 1 }, cancellation.Token).AsTask();
        Check(!write.IsCompleted);
        await cancellation.CancelAsync();
        await Throws<OperationCanceledException>(() => write);
        await Throws<IOException>(() => connection.WriteMessageAsync(new byte[] { 2 }).AsTask());
        var read = await pipe.Reader.ReadAsync();
        Equal(read.Buffer, 0, 0, 0, 1, 1);
        pipe.Reader.AdvanceTo(read.Buffer.End);
        await pipe.Reader.CompleteAsync();
    }

    [Fact(DisplayName = "Caller streams receive separate header and body writes", Timeout = 10000)]
    public static async Task StreamWrites()
    {
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        {
            await using var stream = new RecordingWriteStream();
            await using var connection = new DirectTcpConnection(stream, role, leaveOpen: true);
            if (role == DirectTcpRole.Server)
            {
                await Throws<ArgumentException>(() => connection.WriteMessageAsync(ReadOnlyMemory<byte>.Empty).AsTask());
                Check(stream.WriteSizes.Count == 0);
            }
            else
            {
                Check(await connection.WriteMessageAsync(ReadOnlyMemory<byte>.Empty) == 4);
                Check(stream.WriteSizes.SequenceEqual([4, 0]));
                stream.SetLength(0);
                stream.WriteSizes.Clear();
            }

            Check(await connection.WriteMessageAsync(new byte[] { 7, 8, 9 }) == 7);
            Check(stream.WriteSizes.SequenceEqual([4, 3]));
            Check(stream.GetBuffer().AsSpan(0, 7).SequenceEqual(new byte[] { 0, 0, 0, 3, 7, 8, 9 }));

            var head = new ByteSegment(new byte[] { 1 });
            var tail = head.Append(Memory<byte>.Empty).Append(new byte[] { 2, 3 });
            var segmented = new ReadOnlySequence<byte>(head, 0, tail, tail.Memory.Length);
            Check(await connection.WriteMessageAsync(segmented) == 7);
            Check(stream.WriteSizes.SequenceEqual([4, 3, 4, 1, 2]));
            Check(stream.GetBuffer().AsSpan(7, 7).SequenceEqual(new byte[] { 0, 0, 0, 3, 1, 2, 3 }));

            var payload = new byte[128 * 1024 + 33];
            new Random(39).NextBytes(payload);
            Check(await connection.WriteMessageAsync(payload) == payload.Length + 4);
            Check(stream.WriteSizes.SequenceEqual([4, 3, 4, 1, 2, 4, payload.Length]));
            Check(stream.GetBuffer().AsSpan(18, payload.Length).SequenceEqual(payload));
        }
    }

    [Fact(DisplayName = "Cancellation of a queued stream write keeps the connection writable", Timeout = 10000)]
    public static async Task CanceledQueuedStreamWrite()
    {
        var bodyStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var stream = new RecordingWriteStream
        {
            BeforeWrite = (attempt, token) =>
            {
                if (attempt != 2)
                    return ValueTask.CompletedTask;
                bodyStarted.SetResult();
                return new ValueTask(resume.Task.WaitAsync(token));
            },
        };
        await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen: true);
        var first = connection.WriteMessageAsync(new byte[] { 1 }).AsTask();
        await bodyStarted.Task;
        try
        {
            using var cancel = new CancellationTokenSource();
            var queued = connection.WriteMessageAsync(new byte[] { 2 }, cancel.Token).AsTask();
            Check(!queued.IsCompleted);
            await cancel.CancelAsync();
            await Throws<OperationCanceledException>(() => queued);
        }
        finally
        {
            resume.SetResult();
        }
        Check(await first == 5);
        Check(await connection.WriteMessageAsync(new byte[] { 3 }) == 5);
        Check(stream.ToArray().AsSpan().SequenceEqual(new byte[] { 0, 0, 0, 1, 1, 0, 0, 0, 1, 3 }));
    }

    [Fact(DisplayName = "Required and optional EOF during header and body reads", Timeout = 10000)]
    public static async Task ReadEndOfStream()
    {
        (byte[] Input, string Part, bool RequiredEof)[] cases =
        [
            ([], "header", true),
            ([0, 0, 0], "header", false),
            ([0, 0, 0, 3], "body", true),
            ([0, 0, 0, 3, 1], "body", false),
        ];
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        foreach (var leaveOpen in new[] { false, true })
        {
            foreach (var (input, part, requiredEof) in cases)
            {
                var context = role == DirectTcpRole.Server ? $"transport: read frame {part}: " : "";
                using var requiredInput = new MemoryStream(input);
                await using var required = new DirectTcpConnection(requiredInput, role, leaveOpen);
                var error = await Throws<EndOfStreamException>(() => required.ReadRequiredMessageAsync().AsTask());
                Check(error.GetType() == (requiredEof ? typeof(DirectTcpEndOfStreamException) : typeof(EndOfStreamException)));
                Check(error.Message == context + (requiredEof ? "EOF" : "unexpected EOF"));
                Check(await required.ReadMessageAsync() is null);

                using var optionalInput = new MemoryStream(input);
                await using var optional = new DirectTcpConnection(optionalInput, role, leaveOpen);
                if (input.Length == 0)
                {
                    Check(await optional.ReadMessageAsync() is null);
                }
                else
                {
                    var truncated = await Throws<EndOfStreamException>(() => optional.ReadMessageAsync().AsTask());
                    Check(truncated.GetType() == typeof(EndOfStreamException));
                    Check(truncated.Message == context + "unexpected EOF");
                }
            }
        }
    }

    [Fact(DisplayName = "A stream I/O error ends the current frame read", Timeout = 10000)]
    public static async Task StreamReadErrors()
    {
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        foreach (var leaveOpen in new[] { false, true })
        foreach (var body in new[] { false, true })
        {
            byte[] prefix = body ? [0, 0, 0, 4, 1, 2] : [0, 0];
            var failure = new IOException("Read interrupted by the stream.");
            var failed = false;
            await using var input = new ShortReadStream([.. prefix, 0, 0, 0, 1, 9])
            {
                BeforeRead = (position, _) =>
                {
                    if (failed || position != prefix.Length)
                        return ValueTask.CompletedTask;
                    failed = true;
                    return ValueTask.FromException(failure);
                },
            };
            await using var connection = new DirectTcpConnection(input, role, leaveOpen);
            var error = await Throws<IOException>(() => connection.ReadRequiredMessageAsync().AsTask());
            if (role == DirectTcpRole.Server)
            {
                var part = body ? "body" : "header";
                Check(error.Message == $"transport: read frame {part}: {failure.Message}" && ReferenceEquals(error.InnerException, failure));
            }
            else
            {
                Check(ReferenceEquals(error, failure));
            }
            using var next = await connection.ReadRequiredMessageAsync();
            Equal(next.Payload, 9);
        }
    }

    [Fact(DisplayName = "Invalid frame type and error recovery", Timeout = 10000)]
    public static async Task RejectedFrames()
    {
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        {
            await using var invalid = new DirectTcpConnection(new MemoryStream([0x81, 0, 0, 0, 0, 0, 0, 1, 9]), role);
            await Throws<InvalidDataException>(() => invalid.ReadMessageAsync().AsTask());
            using var frame = (await invalid.ReadMessageAsync())!;
            Equal(frame.Payload, 9);
        }
    }

    [Fact(DisplayName = "Server and client length boundaries", Timeout = 10000)]
    public static async Task RoleBoundaries()
    {
        var payload = new byte[DirectTcpConnection.ServerMaximumMessageLength + 1];
        using var stream = new MemoryStream();
        await using (var client = new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen: true))
        {
            Check(await client.WriteMessageAsync(ReadOnlyMemory<byte>.Empty) == 4);
            var clientError = await Throws<ArgumentOutOfRangeException>(() => client.WriteMessageAsync(payload.AsMemory(1)).AsTask());
            Check(clientError is not FrameTooLargeException);
            Check(clientError.ParamName == "payload" && Equals(clientError.ActualValue, (long)payload.Length - 1));
            var length = DirectTcpConnection.MaximumWirePayloadLength;
            Check(await client.WriteMessageAsync(payload.AsMemory(0, length)) == length + 4);
            Check(stream.GetBuffer().AsSpan(0, 8).SequenceEqual(new byte[] { 0, 0, 0, 0, 0, 255, 255, 255 }));
        }
        stream.SetLength(0);

        await using var server = new DirectTcpConnection(stream, DirectTcpRole.Server, leaveOpen: true);
        var emptyError = await Throws<ArgumentException>(() => server.WriteMessageAsync(ReadOnlyMemory<byte>.Empty).AsTask());
        Check(emptyError is not FrameTooLargeException);
        var memoryError = await Throws<FrameTooLargeException>(() => server.WriteMessageAsync(payload.AsMemory()).AsTask());
        Check(memoryError.ParamName == "payload" && Equals(memoryError.ActualValue, (long)payload.Length));
        var sequence = new ReadOnlySequence<byte>(payload);
        var sequenceError = await Throws<ArgumentOutOfRangeException>(() => server.WriteMessageAsync(sequence).AsTask());
        Check(sequenceError is FrameTooLargeException);
        Check(sequenceError.ParamName == "payload" && Equals(sequenceError.ActualValue, sequence.Length));
        Check(stream.Length == 0);

        Check(await server.WriteMessageAsync(new byte[] { 42 }) == 5);
        Check(stream.ToArray().AsSpan().SequenceEqual(new byte[] { 0, 0, 0, 1, 42 }));
        stream.SetLength(0);
        var serverLength = DirectTcpConnection.ServerMaximumMessageLength;
        Check(await server.WriteMessageAsync(payload.AsMemory(0, serverLength)) == serverLength + 4);
        Check(stream.GetBuffer().AsSpan(0, 4).SequenceEqual(new byte[] { 0, 0, 0, 0 }));
    }

    [Fact(DisplayName = "Leave-open nonseekable streams preserve the following frame", Timeout = 10000)]
    public static async Task LeaveOpenStreamHandoff()
    {
        byte[] following = [0, 0, 0, 1, 9];
        foreach (var size in new[] { 0, 3, 128 * 1024 + 3 })
        {
            var payload = new byte[size];
            new Random(12).NextBytes(payload);
            var input = new byte[DirectTcpConnection.HeaderLength + size + following.Length];
            BinaryPrimitives.WriteUInt32BigEndian(input, (uint)payload.Length);
            payload.CopyTo(input, DirectTcpConnection.HeaderLength);
            following.CopyTo(input, input.Length - following.Length);
            await using var stream = new ShortReadStream(input, maximumRead: size <= 3 ? 3 : 4096);
            Check(!stream.CanSeek);
            await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Server, leaveOpen: true);

            using var frame = await connection.ReadRequiredMessageAsync();
            Equal(frame.Payload, payload);
            if (size != 0)
                frame.Dispose();
            await connection.DisposeAsync();
            await Throws<ObjectDisposedException>(() => Task.FromResult(frame.Payload));
            var remaining = new byte[following.Length];
            await stream.ReadExactlyAsync(remaining);
            Check(remaining.AsSpan().SequenceEqual(following));
        }
    }

    [Fact(DisplayName = "Disposal with pending read and outstanding frame", Timeout = 10000)]
    public static async Task Disposal()
    {
        var pipe = new Pipe();
        var connection = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var read = connection.ReadMessageAsync().AsTask();
        await connection.DisposeAsync();
        await Throws<OperationCanceledException>(() => read);
        await pipe.Writer.CompleteAsync();

        var leaveOpen = new Pipe();
        await leaveOpen.Writer.WriteAsync(new byte[] { 0, 0, 0, 1, 2, 9 });
        var keepPipe = new DirectTcpConnection(leaveOpen.Reader, new Pipe().Writer, DirectTcpRole.Client, leaveOpen: true);
        using var frame = (await keepPipe.ReadMessageAsync())!;
        await keepPipe.DisposeAsync();
        await Throws<ObjectDisposedException>(() => Task.FromResult(frame.Payload));
        var remaining = await leaveOpen.Reader.ReadAsync();
        Equal(remaining.Buffer, 9);
        leaveOpen.Reader.AdvanceTo(remaining.Buffer.End);
        await leaveOpen.Writer.CompleteAsync();
        await leaveOpen.Reader.CompleteAsync();
    }

    private static async Task WritablePipeFrame(bool segmented)
    {
        byte[] bytes = [0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4];
        var sequence = new ReadOnlySequence<byte>(bytes);
        if (segmented)
        {
            var head = new ByteSegment(bytes.AsMemory(0, 5));
            var tail = head.Append(bytes.AsMemory(5));
            sequence = new ReadOnlySequence<byte>(head, 0, tail, tail.Memory.Length);
        }
        await using var connection = new DirectTcpConnection(PipeReader.Create(sequence), new Pipe().Writer, DirectTcpRole.Client);
        using var first = await connection.ReadRequiredMessageAsync();
        var original = first.Payload;
        Check(original.IsSingleSegment == !segmented);
        var writable = first.GetWritablePayloadMemory();
        EditFrame(first, writable);
        Equal(original, 1, 2, 3);
        first.Dispose();

        using var next = await connection.ReadRequiredMessageAsync();
        Equal(next.Payload, 4);
        await connection.DisposeAsync();
        await Throws<ObjectDisposedException>(() => Task.FromResult(next.GetWritablePayloadMemory()));
    }

    private static void EditFrame(DirectTcpFrame frame, Memory<byte> writable)
    {
        Check(writable.Span.SequenceEqual(new byte[] { 1, 2, 3 }));
        writable.Span.Fill(9);
        Check(writable.Equals(frame.GetWritablePayloadMemory()));
        Check(frame.GetPayloadMemory().Equals(writable));
        Equal(frame.Payload, 9, 9, 9);
    }

    private static async Task BufferedNextFrame(bool splitBody)
    {
        const int prefixLength = DirectTcpConnection.HeaderLength + 3;
        // The partial frame pauses the writer, and the next frame alone is below the resume threshold.
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: prefixLength, resumeWriterThreshold: prefixLength));
        await using var receiver = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        byte[] frames = [0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0, 2, 6, 7];

        try
        {
            ValueTask<DirectTcpFrame> firstRead;
            if (splitBody)
            {
                var prefixWrite = pipe.Writer.WriteAsync(frames.AsMemory(0, prefixLength));
                Check(!prefixWrite.IsCompleted);
                firstRead = receiver.ReadRequiredMessageAsync();
                await prefixWrite;
                Check(!firstRead.IsCompleted);
            }
            else
            {
                firstRead = receiver.ReadRequiredMessageAsync();
            }

            var finalWrite = pipe.Writer.WriteAsync(frames.AsMemory(splitBody ? prefixLength : 0));
            using (var first = await firstRead)
            {
                Equal(first.Payload, 1, 2, 3, 4, 5);
                var original = first.GetPayloadMemory();
                var writable = first.GetWritablePayloadMemory();
                Check(original.Equals(writable) == splitBody);
                writable.Span.Fill(8);
                Equal(first.Payload, 8, 8, 8, 8, 8);
                Check(finalWrite.IsCompleted == splitBody);
            }
            Check(finalWrite.IsCompleted);
            await finalWrite;

            // Examining the next frame would make this read wait for more input.
            var secondRead = receiver.ReadRequiredMessageAsync();
            Check(secondRead.IsCompleted);
            using var second = await secondRead;
            Equal(second.Payload, 6, 7);
        }
        finally
        {
            await pipe.Writer.CompleteAsync();
        }
    }

    private static async Task PipeReadPositions(bool fragmented)
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        var reader = new RecordingPipeReader(pipe.Reader);
        var output = new Pipe();
        await using var connection = new DirectTcpConnection(reader, output.Writer, DirectTcpRole.Server, leaveOpen: true);
        byte[] frames = [0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 1, 9];
        var offset = 0;

        reader.CancelPendingRead();
        await Throws<OperationCanceledException>(() => connection.ReadRequiredMessageAsync().AsTask());
        Check(reader.Positions.SequenceEqual([(0L, 0L)]));

        var firstRead = connection.ReadRequiredMessageAsync();
        if (fragmented)
        {
            await pipe.Writer.WriteAsync(frames.AsMemory(0, 2));
            await pipe.Writer.WriteAsync(frames.AsMemory(2, 3));
            Check(reader.Positions.SequenceEqual([(0L, 0L), (2L, 2L), (5L, 5L)]));
            offset = 5;
        }
        else
        {
            var segment = pipe.Writer.GetMemory(5);
            frames.AsSpan(0, 5).CopyTo(segment.Span);
            pipe.Writer.Advance(5);
            // Force the remainder of the first frame into a different segment before flushing.
            var next = pipe.Writer.GetMemory(segment.Length);
            frames.AsSpan(5).CopyTo(next.Span);
            pipe.Writer.Advance(frames.Length - 5);
        }

        var flush = fragmented ? pipe.Writer.WriteAsync(frames.AsMemory(offset)) : pipe.Writer.FlushAsync();
        using (var first = await firstRead)
        {
            Check(first.Payload.IsSingleSegment == fragmented);
            Check(first.GetPayloadMemory().Span.SequenceEqual(new byte[] { 1, 2, 3 }));
            var expected = (fragmented ? (7L, 7L) : (0L, 0L));
            Check(reader.Positions[^1] == expected);
            await Throws<InvalidOperationException>(() => connection.ReadRequiredMessageAsync().AsTask());
        }
        Check(reader.Positions[^1] == (7, 7));

        var nextRead = connection.ReadRequiredMessageAsync();
        Check(nextRead.IsCompletedSuccessfully);
        using var empty = await nextRead;
        Check(empty.Payload.IsEmpty && reader.Positions[^1] == (7, 7));
        await connection.DisposeAsync();
        Check(reader.Positions[^1] == (11, 11));
        await Throws<ObjectDisposedException>(() => Task.FromResult(empty.Payload));

        var remainingRead = pipe.Reader.ReadAsync();
        Check(remainingRead.IsCompletedSuccessfully);
        var remaining = await remainingRead;
        Equal(remaining.Buffer, frames[11..]);
        pipe.Reader.AdvanceTo(remaining.Buffer.End);
        await flush;
        await pipe.Writer.CompleteAsync();
        await pipe.Reader.CompleteAsync();
        await output.Writer.CompleteAsync();
        await output.Reader.CompleteAsync();
    }

    private static async Task StreamWriteErrors(bool leaveOpen)
    {
        foreach (var role in Enum.GetValues<DirectTcpRole>())
        {
            foreach (var (write, part) in new[] { (1, "header"), (2, "body") })
            {
                var failure = new IOException("The stream write failed.");
                await using var stream = new RecordingWriteStream();
                stream.BeforeWrite = (attempt, _) =>
                {
                    if (attempt != write)
                        return ValueTask.CompletedTask;
                    stream.WriteByte(part == "header" ? (byte)0 : (byte)7);
                    return ValueTask.FromException(failure);
                };
                await using var connection = new DirectTcpConnection(stream, role, leaveOpen);
                var error = await Throws<IOException>(() => connection.WriteMessageAsync(new byte[] { 7, 8, 9 }).AsTask());
                if (role == DirectTcpRole.Server)
                    Check(error.Message == $"transport: write frame {part}: {failure.Message}" && ReferenceEquals(error.InnerException, failure));
                else
                    Check(ReferenceEquals(error, failure));
                Check(stream.WriteSizes.Count == write);
                byte[] accepted = part == "header" ? [0] : [0, 0, 0, 3, 7];
                Check(stream.ToArray().AsSpan().SequenceEqual(accepted));
                await connection.DisposeAsync();
                Check(stream.WriteSizes.Count == write && stream.ToArray().AsSpan().SequenceEqual(accepted));
                Check(stream.CanWrite == leaveOpen);
            }
        }
    }

    private static async Task SocketHalfClose(bool useStream, bool observeWrites = false)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(listener.LocalEndpoint);
        using var accepted = await listener.AcceptSocketAsync();
        await using var stream = useStream
            ? observeWrites ? new RecordingNetworkStream(socket) : new NetworkStream(socket, ownsSocket: false)
            : null;
        await using var client = stream is null
            ? new DirectTcpConnection(socket, DirectTcpRole.Client, leaveOpen: true)
            : new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen: true);
        await using var server = new DirectTcpConnection(accepted, DirectTcpRole.Server);
        Check(stream is null ? ReferenceEquals(client.UnderlyingSocket, socket) : ReferenceEquals(client.UnderlyingStream, stream));
        Check(await client.WriteMessageAsync(new byte[] { 7 }) == 5);
        Check(await client.WriteMessageAsync(ReadOnlyMemory<byte>.Empty) == 4);
        if (stream is RecordingNetworkStream recorded)
            Check(recorded.WriteSizes.SequenceEqual([4, 1, 4, 0]));
        socket.Shutdown(SocketShutdown.Send);
        using (var frame = (await server.ReadMessageAsync())!)
            Equal(frame.Payload, 7);
        using (var empty = await server.ReadRequiredMessageAsync())
            Check(empty.Payload.IsEmpty);
        Check(await server.ReadMessageAsync() is null);
        Check(await server.WriteMessageAsync(new byte[] { 42 }) == 5);
        using (var frame = (await client.ReadMessageAsync())!)
            Equal(frame.Payload, 42);
        await client.DisposeAsync();
        Check(!socket.SafeHandle.IsClosed);
    }

    private static async Task LeaveOpenSocketHandoff(bool useStream)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await sender.ConnectAsync(listener.LocalEndpoint);
        using var socket = await listener.AcceptSocketAsync();
        await using var source = new NetworkStream(sender, ownsSocket: false);
        await using var raw = new NetworkStream(socket, ownsSocket: false);
        byte[] following = [0, 0, 0, 1, 9];
        byte[] input = [0, 0, 0, 3, 1, 2, 3, .. following];
        await source.WriteAsync(input);
        sender.Shutdown(SocketShutdown.Send);

        await using var connection = useStream
            ? new DirectTcpConnection(raw, DirectTcpRole.Server, leaveOpen: true)
            : new DirectTcpConnection(socket, DirectTcpRole.Server, leaveOpen: true);
        using (var frame = await connection.ReadRequiredMessageAsync())
            Equal(frame.Payload, 1, 2, 3);
        await connection.DisposeAsync();

        Check(!socket.SafeHandle.IsClosed);
        var remaining = new byte[following.Length];
        await raw.ReadExactlyAsync(remaining);
        Check(remaining.AsSpan().SequenceEqual(following));
    }

    private static void Equal(ReadOnlySequence<byte> payload, params byte[] expected) =>
        Check(payload.ToArray().AsSpan().SequenceEqual(expected));

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Assertion failed.");
    }

    private static async Task<T> Throws<T>(Func<Task> action) where T : Exception
    {
        try
        {
            await action();
        }
        catch (T error)
        {
            return error;
        }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}

sealed class TrackingMemoryPool : MemoryPool<byte>
{
    private int _outstanding;
    public int Outstanding => Volatile.Read(ref _outstanding);
    public override int MaxBufferSize => 4096;

    public override IMemoryOwner<byte> Rent(int minBufferSize = -1)
    {
        Interlocked.Increment(ref _outstanding);
        return new Owner(this, new byte[minBufferSize < 0 ? MaxBufferSize : minBufferSize]);
    }

    protected override void Dispose(bool disposing) { }

    private sealed class Owner : IMemoryOwner<byte>
    {
        private readonly TrackingMemoryPool _pool;

        public Memory<byte> Memory { get; }

        public Owner(TrackingMemoryPool pool, byte[] bytes)
        {
            _pool = pool;
            Memory = bytes;
        }
        public void Dispose() => Interlocked.Decrement(ref _pool._outstanding);
    }
}

sealed class RecordingPipeReader : PipeReader
{
    private readonly PipeReader _reader;

    private ReadOnlySequence<byte> _buffer;
    private long _totalConsumed;
    public List<(long Consumed, long Examined)> Positions { get; } = [];

    public RecordingPipeReader(PipeReader reader)
    {
        _reader = reader;
    }

    public override void AdvanceTo(SequencePosition consumed) => AdvanceTo(consumed, consumed);

    public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
    {
        var consumedOffset = _totalConsumed + _buffer.Slice(0, consumed).Length;
        Positions.Add((consumedOffset, _totalConsumed + _buffer.Slice(0, examined).Length));
        _totalConsumed = consumedOffset;
        _reader.AdvanceTo(consumed, examined);
    }

    public override void CancelPendingRead() => _reader.CancelPendingRead();
    public override void Complete(Exception? exception = null) => _reader.Complete(exception);

    public override async ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
    {
        var result = await _reader.ReadAsync(cancellationToken);
        _buffer = result.Buffer;
        return result;
    }

    public override bool TryRead(out ReadResult result)
    {
        if (!_reader.TryRead(out result))
            return false;
        _buffer = result.Buffer;
        return true;
    }
}

sealed class ByteSegment : ReadOnlySequenceSegment<byte>
{
    public ByteSegment(ReadOnlyMemory<byte> memory) => Memory = memory;

    public ByteSegment Append(ReadOnlyMemory<byte> memory)
    {
        var next = new ByteSegment(memory) { RunningIndex = RunningIndex + Memory.Length };
        Next = next;
        return next;
    }
}

sealed class RecordingWriteStream : MemoryStream
{
    public List<int> WriteSizes { get; } = [];
    public Func<int, CancellationToken, ValueTask>? BeforeWrite { get; set; }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        WriteSizes.Add(buffer.Length);
        if (BeforeWrite is { } before)
            await before(WriteSizes.Count, cancellationToken);
        await base.WriteAsync(buffer, cancellationToken);
    }
}

sealed class ShortReadStream : MemoryStream
{
    private readonly int _maximumRead;

    public Func<long, CancellationToken, ValueTask>? BeforeRead { get; init; }
    public override bool CanSeek => false;
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public ShortReadStream(byte[] buffer, int maximumRead = 2) : base(buffer)
    {
        _maximumRead = maximumRead;
    }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (BeforeRead is { } before)
            await before(base.Position, cancellationToken);
        return await base.ReadAsync(buffer[..Math.Min(_maximumRead, buffer.Length)], cancellationToken);
    }
}

sealed class RecordingNetworkStream : NetworkStream
{
    public List<int> WriteSizes { get; } = [];

    public RecordingNetworkStream(Socket socket) : base(socket, ownsSocket: false) { }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        WriteSizes.Add(buffer.Length);
        return base.WriteAsync(buffer, cancellationToken);
    }
}
