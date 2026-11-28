using System.Buffers.Binary;
using System.IO.Pipelines;
using Smb.Transport;

internal static class CopyMeasurements
{
    public static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Console.WriteLine("boundary | payload bytes | copied payload bytes | stream writes");
        await MeasureStreamWriteAsync(256, timeout.Token);
        await MeasureStreamWriteAsync(128 * 1024, timeout.Token);
        await MeasureCoalescedReadsAsync(timeout.Token);
        await MeasureFragmentedReadAsync(timeout.Token);
    }

    private static async Task MeasureStreamWriteAsync(int size, CancellationToken cancellationToken)
    {
        var bytes = Payload(size);
        await using var stream = new WriteObserver(bytes);
        await using var connection = new DirectTcpConnection(stream, DirectTcpRole.Server, leaveOpen: true);
        var written = await connection.WriteMessageAsync(bytes, cancellationToken);
        Check(written == DirectTcpConnection.HeaderLength + size && stream.ObservedPayload == size);
        Console.WriteLine($"stream write | {size} | {stream.CopiedPayload} | {stream.WriteCalls}");
    }

    private static async Task MeasureCoalescedReadsAsync(CancellationToken cancellationToken)
    {
        var pipe = new Pipe();
        await using var connection = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var first = Payload(256);
        var second = Payload(512);
        var header = DirectTcpConnection.HeaderLength;
        var total = 2 * header + first.Length + second.Length;
        var source = pipe.Writer.GetMemory(total)[..total];
        WriteFrame(source[..(header + first.Length)], first);
        WriteFrame(source[(header + first.Length)..], second);
        pipe.Writer.Advance(total);
        await pipe.Writer.FlushAsync(cancellationToken);

        var copied = 0;
        using (var frame = await connection.ReadMessageAsync(cancellationToken) ?? throw new EndOfStreamException())
            copied += CopiedBytes(frame, source.Slice(header, first.Length));
        using (var frame = await connection.ReadMessageAsync(cancellationToken) ?? throw new EndOfStreamException())
            copied += CopiedBytes(frame, source.Slice(2 * header + first.Length, second.Length));
        await pipe.Writer.CompleteAsync();
        Console.WriteLine($"two coalesced pipe reads | {first.Length + second.Length} | {copied} | -");
    }

    private static async Task MeasureFragmentedReadAsync(CancellationToken cancellationToken)
    {
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        await using var connection = new DirectTcpConnection(pipe.Reader, new Pipe().Writer, DirectTcpRole.Server);
        var bytes = Payload(4096);
        const int fragmentLength = 137;
        var header = DirectTcpConnection.HeaderLength;
        var first = pipe.Writer.GetMemory(header + fragmentLength)[..(header + fragmentLength)];
        BinaryPrimitives.WriteUInt32BigEndian(first.Span, (uint)bytes.Length);
        bytes.AsSpan(0, fragmentLength).CopyTo(first.Span[header..]);
        pipe.Writer.Advance(first.Length);
        var read = connection.ReadMessageAsync(cancellationToken);
        await pipe.Writer.FlushAsync(cancellationToken);
        Check(!read.IsCompleted);

        var second = pipe.Writer.GetMemory(bytes.Length - fragmentLength)[..(bytes.Length - fragmentLength)];
        bytes.AsSpan(fragmentLength).CopyTo(second.Span);
        pipe.Writer.Advance(second.Length);
        var flushed = pipe.Writer.FlushAsync(cancellationToken);
        int copied;
        using (var frame = await read ?? throw new EndOfStreamException())
        {
            Check(frame.Payload.IsSingleSegment && frame.Payload.FirstSpan.SequenceEqual(bytes));
            var result = frame.Payload.First;
            copied = (result[..fragmentLength].Equals(first[header..]) ? 0 : fragmentLength) +
                (result[fragmentLength..].Equals(second) ? 0 : second.Length);
        }
        await flushed;
        await pipe.Writer.CompleteAsync();
        Console.WriteLine($"fragmented pipe read | {bytes.Length} | {copied} | -");
    }

    private static int CopiedBytes(DirectTcpFrame frame, ReadOnlyMemory<byte> source)
    {
        Check(frame.Payload.IsSingleSegment && frame.Payload.FirstSpan.SequenceEqual(source.Span));
        return frame.Payload.First.Equals(source) ? 0 : source.Length;
    }

    private static void WriteFrame(Memory<byte> frame, ReadOnlySpan<byte> payload)
    {
        BinaryPrimitives.WriteUInt32BigEndian(frame.Span, (uint)payload.Length);
        payload.CopyTo(frame.Span[DirectTcpConnection.HeaderLength..]);
    }

    private static byte[] Payload(int size)
    {
        var bytes = new byte[size];
        new Random(size).NextBytes(bytes);
        return bytes;
    }

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidDataException("Unexpected contents or frame boundaries in copy measurement.");
    }

    private sealed class WriteObserver : MemoryStream
    {
        private readonly ReadOnlyMemory<byte> _source;

        private int _remainingHeader = DirectTcpConnection.HeaderLength;
        public int ObservedPayload { get; private set; }
        public int CopiedPayload { get; private set; }
        public int WriteCalls { get; private set; }

        public WriteObserver(ReadOnlyMemory<byte> source)
        {
            _source = source;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WriteCalls++;
            var header = Math.Min(_remainingHeader, buffer.Length);
            _remainingHeader -= header;
            var payload = buffer[header..];
            if (!payload.IsEmpty)
            {
                var expected = _source.Slice(ObservedPayload, payload.Length);
                Check(payload.Span.SequenceEqual(expected.Span));
                if (!expected.Equals(payload))
                    CopiedPayload += payload.Length;
                ObservedPayload += payload.Length;
            }
            return ValueTask.CompletedTask;
        }
    }
}
