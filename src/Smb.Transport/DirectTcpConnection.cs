using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Smb.Transport;

/// <summary>Reads and writes SMB Direct-TCP messages over a duplex byte stream.</summary>
public sealed class DirectTcpConnection : IAsyncDisposable
{
    public const int HeaderLength = 4;
    public const int MaximumWirePayloadLength = 0xFF_FFFF;
    public const int ServerMaximumMessageLength = 16 << 20;

    private const int WriteChunkSize = 64 * 1024;
    private const int SmallSocketPayloadSize = 4096;
    private const int SmallServerSocketFrameSize = 8 * 1024;
    private const int InitialPartialBufferSize = 64 * 1024;

    private readonly PipeReader _input;
    private readonly PipeWriter _output;
    private readonly FrameBoundedReadStream? _boundedInput;
    private readonly bool _leavePipesOpen;
    private readonly bool _splitStreamWrites;
    private readonly DirectTcpRole _role;
    private readonly SemaphoreSlim _readGate = new SemaphoreSlim(1);
    private readonly SemaphoreSlim _writeGate = new SemaphoreSlim(1);
    private readonly CancellationTokenSource _closing = new CancellationTokenSource();
    private readonly Lock _disposeLock = new Lock();
    private readonly object _frameLock = new object();
    private readonly byte[] _header = new byte[HeaderLength];
    private int _headerBytes;
    private int _bodyLength;
    private int _bodyBytes;
    private byte[]? _body;
    private DirectTcpFrame? _frame;
    private SequencePosition? _frameEnd;
    private Task? _disposeTask;
    private Exception? _writeError;

    public Stream? UnderlyingStream { get; }
    public Socket? UnderlyingSocket { get; }

    /// <summary>Creates a connection from pipes. By default disposal completes both pipes.</summary>
    public DirectTcpConnection(PipeReader input, PipeWriter output, DirectTcpRole role, bool leaveOpen = false)
    {
        _input = input ?? throw new ArgumentNullException(nameof(input));
        _output = output ?? throw new ArgumentNullException(nameof(output));
        _role = ValidateRole(role);
        _leavePipesOpen = leaveOpen;
    }

    public DirectTcpConnection(IDuplexPipe pipe, DirectTcpRole role, bool leaveOpen = false)
        : this((pipe ?? throw new ArgumentNullException(nameof(pipe))).Input, pipe.Output, role, leaveOpen)
    {
    }

    /// <summary>Creates a connection from a stream. By default disposal closes the stream.</summary>
    /// <remarks>
    /// A wrapper or other caller-supplied stream receives separate header and body writes. An exact
    /// <see cref="NetworkStream"/> can send a small frame in one write. With <paramref name="leaveOpen"/>
    /// set, each read of a complete frame leaves the following bytes available on the stream.
    /// </remarks>
    public DirectTcpConnection(Stream stream, DirectTcpRole role, bool leaveOpen = false)
        : this(stream, role, leaveOpen, socket: null)
    {
    }

    /// <summary>Creates a connection from a connected TCP socket. By default disposal closes the socket.</summary>
    /// <remarks>With <paramref name="leaveOpen"/> set, each read of a complete frame leaves the following
    /// bytes available on the socket.</remarks>
    public DirectTcpConnection(Socket socket, DirectTcpRole role, bool leaveOpen = false)
        : this(new NetworkStream(socket, ownsSocket: !leaveOpen), role, leaveOpen, socket)
    {
    }

    private DirectTcpConnection(Stream stream, DirectTcpRole role, bool leaveOpen, Socket? socket)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _role = ValidateRole(role);
        if (leaveOpen)
            _boundedInput = new FrameBoundedReadStream(stream);

        var inputOptions = socket is not null ? new StreamPipeReaderOptions(bufferSize: 64 * 1024, minimumReadSize: 4096, leaveOpen: true, useZeroByteReads: true) : new StreamPipeReaderOptions(leaveOpen: true);
        _input = PipeReader.Create(_boundedInput ?? stream, inputOptions);
        _output = socket is null ? PipeWriter.Create(stream, new StreamPipeWriterOptions(leaveOpen: leaveOpen)) : PipeWriter.Create(stream);
        UnderlyingStream = stream;
        UnderlyingSocket = socket;
        _splitStreamWrites = stream.GetType() != typeof(NetworkStream);
    }

    /// <summary>Reads and leases one frame, including an empty frame.</summary>
    /// <exception cref="DirectTcpEndOfStreamException">The input ended before the first byte of the current header or body.</exception>
    /// <exception cref="EndOfStreamException">The input ended after a partial header or a partial body.</exception>
    /// <remarks>Dispose the returned frame before reading another. A canceled read can be retried.</remarks>
    public ValueTask<DirectTcpFrame> ReadRequiredMessageAsync(CancellationToken cancellationToken = default) => ReadMessageCoreAsync(required: true, cancellationToken)!;

    /// <summary>
    /// Reads one frame, or returns null at a clean end of input. Disposing the frame releases
    /// its buffers. A canceled read can be retried, including after receiving part of the frame.
    /// </summary>
    /// <exception cref="EndOfStreamException">The input ended within a frame.</exception>
    public ValueTask<DirectTcpFrame?> ReadMessageAsync(CancellationToken cancellationToken = default) => ReadMessageCoreAsync(required: false, cancellationToken);

    /// <summary>Reads a required frame into caller-owned memory and returns its payload length.</summary>
    /// <remarks>
    /// Only received payload bytes are written. A truncated body leaves its received prefix in the destination.
    /// Keep the destination available to the read until the operation completes.
    /// After cancellation or a stream timeout that leaves the frame in progress, retry with any sufficiently
    /// large destination or use a lease read to resume the frame.
    /// If the destination is too small, the parsed header is retained for a retry and the destination is unchanged.
    /// </remarks>
    /// <exception cref="ArgumentException">The destination is shorter than the declared payload.</exception>
    /// <exception cref="DirectTcpEndOfStreamException">The input ended before the first byte of the current header or body.</exception>
    /// <exception cref="EndOfStreamException">The input ended after a partial header or a partial body.</exception>
    public ValueTask<int> ReadMessageIntoAsync(Memory<byte> destination, CancellationToken cancellationToken = default) => ReadMessageCoreAsync(required: true, destination, static (_, length) => length, cancellationToken);

    /// <inheritdoc cref="WriteMessageAsync(ReadOnlySequence{byte}, CancellationToken)"/>
    public ValueTask<int> WriteMessageAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) => WriteMessageAsync(new ReadOnlySequence<byte>(payload), cancellationToken);

    /// <summary>Writes one frame and returns the number of bytes sent, including the header.</summary>
    /// <remarks>A split stream write sends each nonempty body segment separately. A client frame with an
    /// empty body still calls a caller-supplied stream that receives split writes.</remarks>
    /// <exception cref="FrameTooLargeException">
    /// The server payload exceeds <see cref="ServerMaximumMessageLength"/>. No bytes are written.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">The client payload exceeds <see cref="MaximumWirePayloadLength"/>.</exception>
    public async ValueTask<int> WriteMessageAsync(ReadOnlySequence<byte> payload, CancellationToken cancellationToken = default)
    {
        using var operation = LinkCancellation(ref cancellationToken);
        ThrowIfInvalidPayloadLength(payload.Length, _role);

        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_writeError is not null)
                ThrowInterruptedWrite();

            cancellationToken.ThrowIfCancellationRequested();

            // The frame budget includes the SMB and Direct-TCP headers as well as the file data.
            var smallWriteSize = UnderlyingSocket is not null && _role == DirectTcpRole.Server ? SmallServerSocketFrameSize - HeaderLength : SmallSocketPayloadSize;
            var directStreamWrite = UnderlyingStream is not null && (_splitStreamWrites || payload.Length > smallWriteSize);
            var part = "header";

            try
            {
                if (directStreamWrite)
                {
                    BufferHeader(payload.Length, default);
                    CheckFlush(await _output.FlushAsync(cancellationToken).ConfigureAwait(false), cancellationToken);
                    part = "body";

                    // StreamPipeWriter sends each memory directly without an intermediate copy.
                    if (payload.IsEmpty)
                        await UnderlyingStream!.WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);

                    foreach (var segment in payload)
                    {
                        if (!segment.IsEmpty)
                            CheckFlush(await _output.WriteAsync(segment, cancellationToken).ConfigureAwait(false), cancellationToken);
                    }
                }
                else
                {
                    var firstCount = (int)Math.Min(payload.Length, WriteChunkSize - HeaderLength);
                    BufferHeader(payload.Length, payload.Slice(0, firstCount));
                    CheckFlush(await _output.FlushAsync(cancellationToken).ConfigureAwait(false), cancellationToken);
                    part = "body";

                    var remaining = payload.Slice(firstCount);
                    while (!remaining.IsEmpty)
                    {
                        var count = (int)Math.Min(remaining.Length, WriteChunkSize);
                        remaining.Slice(0, count).CopyTo(_output.GetSpan(count));
                        _output.Advance(count);
                        remaining = remaining.Slice(count);
                        CheckFlush(await _output.FlushAsync(cancellationToken).ConfigureAwait(false), cancellationToken);
                    }
                }
            }
            catch (Exception error)
            {
                _writeError = error;
                if (_role == DirectTcpRole.Server && error is IOException)
                    ThrowWriteError(part, error);

                throw;
            }

            return HeaderLength + (int)payload.Length;
        }
        finally
        {
            _writeGate.Release();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfInvalidPayloadLength(long length, DirectTcpRole role)
        {
            var maximumLength = role == DirectTcpRole.Server ? ServerMaximumMessageLength : MaximumWirePayloadLength;
            if (length > maximumLength)
                ThrowFrameTooLarge(length, role);
            if (length == 0 && role == DirectTcpRole.Server)
                ThrowEmptyFrame();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowFrameTooLarge(long length, DirectTcpRole role)
        {
            if (role == DirectTcpRole.Server)
                throw new FrameTooLargeException(nameof(payload), length);

            throw new ArgumentOutOfRangeException(nameof(payload), length, "max transport size exceeds");
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowEmptyFrame() => throw new ArgumentException("transport: cannot write empty frame", nameof(payload));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowWriteError(string part, Exception error) => throw new IOException($"transport: write frame {part}: {error.Message}", error);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInterruptedWrite() => throw new IOException("The previous frame write was interrupted.");
    }

    public ValueTask DisposeAsync()
    {
        lock (_disposeLock)
            return new ValueTask(_disposeTask ??= DisposeCoreAsync());
    }

    // The SMB client wraps the Go EOF sentinels in its own transport error. A frame ending
    // here must remain distinguishable from an exception thrown by a caller-supplied stream.
    internal ValueTask<DirectTcpFrame> ReadRequiredMessageAsync(CancellationToken cancellationToken, Func<bool, Exception> createEndOfStreamError) =>
        ReadMessageCoreAsync(required: true, destination: null, static (frame, _) => frame!, cancellationToken, createEndOfStreamError);

    // Called with the frame lock held by DirectTcpFrame or DisposeCoreAsync.
    internal void ReleaseFrame()
    {
        _frame = null;
        if (_frameEnd is { } end)
        {
            _frameEnd = null;
            _input.AdvanceTo(end, end);
        }
    }

    private ValueTask<DirectTcpFrame?> ReadMessageCoreAsync(bool required, CancellationToken cancellationToken) => ReadMessageCoreAsync(required, destination: null, static (frame, _) => frame, cancellationToken);

    private async ValueTask<TResult> ReadMessageCoreAsync<TResult>(
        bool required,
        Memory<byte>? destination,
        Func<DirectTcpFrame?, int, TResult> complete,
        CancellationToken cancellationToken,
        Func<bool, Exception>? createEndOfStreamError = null)
    {
        using var operation = LinkCancellation(ref cancellationToken);
        if (!await _readGate.WaitAsync(0, CancellationToken.None))
            ThrowConcurrentRead();

        try
        {
            lock (_frameLock)
            {
                if (_frame is not null)
                    ThrowOutstandingFrame();
            }

            if (destination is { } retryDestination)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_headerBytes == HeaderLength && retryDestination.Length < _bodyLength)
                    ThrowDestinationTooSmall(_bodyLength);

                if (_body is { } partial)
                {
                    partial.AsSpan(0, _bodyBytes).CopyTo(retryDestination.Span);
                    ArrayPool<byte>.Shared.Return(partial);
                    _body = null;
                }
            }

            while (true)
            {
                ReadResult result;
                try
                {
                    if (_boundedInput is { } bounded)
                        bounded.ReadLimit = _headerBytes < HeaderLength ? HeaderLength - _headerBytes : _bodyLength - _bodyBytes;

                    result = await _input.ReadAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (IOException error)
                {
                    var part = _headerBytes < HeaderLength ? "header" : "body";
                    ReleasePartialFrame();

                    if (_role == DirectTcpRole.Server)
                        ThrowReadError(part, error);

                    throw;
                }

                var buffer = result.Buffer;
                if (result.IsCanceled)
                {
                    _input.AdvanceTo(buffer.Start, buffer.Start);
                    throw new OperationCanceledException(cancellationToken);
                }

                if (_headerBytes < HeaderLength)
                {
                    var count = (int)Math.Min(buffer.Length, HeaderLength - _headerBytes);
                    buffer.Slice(0, count).CopyTo(_header.AsSpan(_headerBytes));
                    _headerBytes += count;
                    buffer = buffer.Slice(count);

                    if (_headerBytes == HeaderLength)
                    {
                        if (_header[0] != 0)
                        {
                            _headerBytes = 0;
                            _input.AdvanceTo(buffer.Start, buffer.Start);
                            ThrowInvalidFrameType(_role, _header[0]);
                        }

                        _bodyLength = (int)BinaryPrimitives.ReadUInt32BigEndian(_header);
                        if (destination is { } target && target.Length < _bodyLength)
                        {
                            _input.AdvanceTo(buffer.Start, buffer.Start);
                            ThrowDestinationTooSmall(_bodyLength);
                        }
                    }
                }

                if (_headerBytes == HeaderLength)
                {
                    if (destination is null && _body is null && buffer.Length >= _bodyLength)
                    {
                        var payload = buffer.Slice(0, _bodyLength);
                        ResetReadState();
                        return complete(HoldFrame(payload), 0);
                    }

                    var count = (int)Math.Min(buffer.Length, _bodyLength - _bodyBytes);
                    if (count > 0)
                    {
                        Span<byte> target;
                        if (destination is { } callerBuffer)
                        {
                            target = callerBuffer.Span[_bodyBytes..];
                        }
                        else
                        {
                            EnsurePartialBuffer(_bodyBytes + count);
                            target = _body.AsSpan(_bodyBytes);
                        }

                        buffer.Slice(0, count).CopyTo(target);
                        _bodyBytes += count;
                        buffer = buffer.Slice(count);
                    }

                    if (_bodyBytes == _bodyLength)
                    {
                        var body = _body;
                        var length = _bodyLength;
                        ResetReadState();
                        _input.AdvanceTo(buffer.Start, buffer.Start);

                        var frame = body is null ? null : HoldFrame(new ReadOnlySequence<byte>(body, 0, length), body);
                        return complete(frame, length);
                    }
                }

                _input.AdvanceTo(buffer.End);
                if (result.IsCompleted)
                {
                    var betweenFrames = _headerBytes == 0;
                    var noBytesInPart = betweenFrames || (_headerBytes == HeaderLength && _bodyBytes == 0);
                    var part = _headerBytes < HeaderLength ? "header" : "body";
                    ReleasePartialFrame();
                    if (createEndOfStreamError is not null)
                        throw createEndOfStreamError(noBytesInPart);

                    if (required && noBytesInPart)
                        ThrowEndOfStream(_role, part);

                    if (betweenFrames)
                        return complete(null, 0);

                    ThrowUnexpectedEndOfStream(_role, part);
                }
            }
        }
        catch (Exception) when (destination.HasValue && _body is null && _bodyBytes > 0)
        {
            // If the read left a frame in progress, detach its prefix before returning the caller's buffer.
            EnsurePartialBuffer(_bodyBytes);
            destination.Value.Span[.._bodyBytes].CopyTo(_body);
            throw;
        }
        finally
        {
            _readGate.Release();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowDestinationTooSmall(int length) => throw new ArgumentException($"The destination must have room for the {length}-byte payload.", nameof(destination));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidFrameType(DirectTcpRole role, byte type) => throw new InvalidDataException(role == DirectTcpRole.Server ? $"transport: unexpected frame type byte 0x{type:x2}" : "invalid transport format");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowConcurrentRead() => throw new InvalidOperationException("A frame read is already in progress.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowOutstandingFrame() => throw new InvalidOperationException("Dispose the outstanding frame before reading another.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowReadError(string part, IOException error) => throw new IOException($"transport: read frame {part}: {error.Message}", error);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowEndOfStream(DirectTcpRole role, string part) => throw new DirectTcpEndOfStreamException(role == DirectTcpRole.Server ? $"transport: read frame {part}: EOF" : "EOF");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUnexpectedEndOfStream(DirectTcpRole role, string part) => throw new EndOfStreamException(role == DirectTcpRole.Server ? $"transport: read frame {part}: unexpected EOF" : "unexpected EOF");
    }

    private async Task DisposeCoreAsync()
    {
        await _closing.CancelAsync().ConfigureAwait(false);
        await _readGate.WaitAsync().ConfigureAwait(false);
        await _writeGate.WaitAsync().ConfigureAwait(false);

        try
        {
            lock (_frameLock)
                _frame?.Dispose();

            ReleasePartialFrame();

            if (!_leavePipesOpen)
            {
                try
                {
                    await _input.CompleteAsync().ConfigureAwait(false);
                }
                finally
                {
                    // Completing a stream writer normally flushes pending bytes. A failed frame
                    // may have reached the stream in part, so those bytes must not be retried.
                    await _output.CompleteAsync(UnderlyingStream is null ? null : _writeError).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _writeGate.Release();
            _readGate.Release();
        }
    }

    private CancellationTokenSource? LinkCancellation(ref CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_closing.IsCancellationRequested, this);
        if (!cancellationToken.CanBeCanceled)
        {
            cancellationToken = _closing.Token;
            return null;
        }

        var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        cancellationToken = linked.Token;
        return linked;
    }

    private void BufferHeader(long length, ReadOnlySequence<byte> firstChunk)
    {
        var size = HeaderLength + (int)firstChunk.Length;
        var buffer = _output.GetSpan(size);
        BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)length & MaximumWirePayloadLength);
        firstChunk.CopyTo(buffer[HeaderLength..]);
        _output.Advance(size);
    }

    private DirectTcpFrame HoldFrame(ReadOnlySequence<byte> payload, byte[]? rented = null)
    {
        lock (_frameLock)
        {
            // An assembled frame already advanced the reader. A borrowed frame holds the pipe until disposal.
            _frameEnd = rented is null ? payload.End : null;
            return _frame = new DirectTcpFrame(this, _frameLock, payload, rented);
        }
    }

    private void EnsurePartialBuffer(int needed)
    {
        if (_body is null)
        {
            _body = ArrayPool<byte>.Shared.Rent(Math.Max(needed, Math.Min(_bodyLength, InitialPartialBufferSize)));
        }
        else if (_body.Length < needed)
        {
            var previous = _body;
            _body = ArrayPool<byte>.Shared.Rent(Math.Max(needed, Math.Min(_bodyLength, previous.Length * 2)));
            previous.AsSpan(0, _bodyBytes).CopyTo(_body);
            ArrayPool<byte>.Shared.Return(previous);
        }
    }

    private void ResetReadState()
    {
        _headerBytes = 0;
        _bodyLength = 0;
        _bodyBytes = 0;
        _body = null;
    }

    private void ReleasePartialFrame()
    {
        if (_body is not null)
            ArrayPool<byte>.Shared.Return(_body);

        ResetReadState();
    }

    private static void CheckFlush(FlushResult result, CancellationToken cancellationToken)
    {
        if (result.IsCanceled)
            ThrowCanceled(cancellationToken);
        if (result.IsCompleted)
            ThrowPipeCompleted();

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowCanceled(CancellationToken token) => throw new OperationCanceledException(token);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowPipeCompleted() => throw new IOException("The peer completed the output pipe.");
    }

    private static DirectTcpRole ValidateRole(DirectTcpRole role) => role is DirectTcpRole.Server or DirectTcpRole.Client ? role : throw new ArgumentOutOfRangeException(nameof(role));

    // StreamPipeReader's buffer size is a minimum rental size, so it cannot enforce a frame boundary.
    private sealed class FrameBoundedReadStream : Stream
    {
        private readonly Stream _source;

        public int ReadLimit { get; set; }
        public override bool CanRead => _source.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public FrameBoundedReadStream(Stream source)
        {
            _source = source;
        }

        public override int Read(byte[] buffer, int offset, int count) => _source.Read(buffer, offset, Math.Min(ReadLimit, count));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _source.ReadAsync(buffer[..Math.Min(ReadLimit, buffer.Length)], cancellationToken);

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}