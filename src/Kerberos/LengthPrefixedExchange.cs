using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;

namespace Smb.Kerberos;

internal static class LengthPrefixedExchange
{
    internal static async Task<byte[]> ExchangeAsync(Stream stream, ReadOnlyMemory<byte> request,
        int prefixSize, int maximumMessageSize, CancellationToken cancellationToken)
    {
        if (request.IsEmpty || request.Length > maximumMessageSize)
            throw new InvalidDataException("Invalid length-prefixed Kerberos request size.");
        var writer = PipeWriter.Create(stream, new StreamPipeWriterOptions(leaveOpen: true));
        try
        {
            WriteFrame(writer, request, prefixSize);
            FlushResult flush = await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (flush.IsCanceled)
                throw new OperationCanceledException(cancellationToken);
        }
        finally
        {
            await writer.CompleteAsync().ConfigureAwait(false);
        }

        var reader = PipeReader.Create(stream, new StreamPipeReaderOptions(leaveOpen: true));
        try
        {
            return await ReadFrameAsync(reader, prefixSize, maximumMessageSize, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await reader.CompleteAsync().ConfigureAwait(false);
        }
    }

    private static void WriteFrame(PipeWriter writer, ReadOnlyMemory<byte> request, int prefixSize)
    {
        Span<byte> prefix = writer.GetSpan(prefixSize);
        switch (prefixSize)
        {
            case 2:
                BinaryPrimitives.WriteUInt16BigEndian(prefix, checked((ushort)request.Length));
                break;
            case 4:
                BinaryPrimitives.WriteInt32BigEndian(prefix, request.Length);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(prefixSize));
        }

        writer.Advance(prefixSize);
        writer.Write(request.Span);
    }

    private static async Task<byte[]> ReadFrameAsync(PipeReader reader, int prefixSize, int maximumMessageSize,
        CancellationToken cancellationToken)
    {
        byte[]? message = null;
        int copied = 0;
        while (true)
        {
            ReadResult read = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            ReadOnlySequence<byte> buffer = read.Buffer;
            SequencePosition consumed = buffer.Start;
            SequencePosition examined = buffer.End;
            try
            {
                if (read.IsCanceled)
                    throw new OperationCanceledException(cancellationToken);

                if (message is null && TryReadLength(buffer, prefixSize, out int length, out SequencePosition afterPrefix))
                {
                    if (length <= 0 || length > maximumMessageSize)
                        throw new InvalidDataException("Invalid length-prefixed Kerberos transport message size.");
                    consumed = afterPrefix;
                    message = new byte[length];
                }

                if (message is not null)
                {
                    ReadOnlySequence<byte> body = buffer.Slice(consumed);
                    int available = (int)Math.Min(body.Length, message.Length - copied);
                    body.Slice(0, available).CopyTo(message.AsSpan(copied));
                    copied += available;
                    consumed = body.GetPosition(available);
                    if (copied == message.Length)
                    {
                        examined = consumed;
                        return message;
                    }
                }

                if (read.IsCompleted)
                    throw new EndOfStreamException("Truncated length-prefixed Kerberos transport message.");
            }
            finally
            {
                reader.AdvanceTo(consumed, examined);
            }
        }
    }

    private static bool TryReadLength(ReadOnlySequence<byte> buffer, int prefixSize, out int length, out SequencePosition consumed)
    {
        var reader = new SequenceReader<byte>(buffer);
        bool complete;
        if (prefixSize == 2)
        {
            complete = reader.TryReadBigEndian(out short value);
            length = (ushort)value;
        }
        else
        {
            complete = reader.TryReadBigEndian(out length);
        }
        consumed = reader.Position;
        return complete;
    }
}
