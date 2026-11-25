using System.Buffers;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class ErrorResponse
{
    public byte ErrorContextCount { get; set; }
    public ReadOnlyMemory<byte> ErrorData { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int fixedSize = 8;
        var size = checked(fixedSize + ErrorData.Length);
        var body = Reserve(destination, size);
        Put16(body[..2], 9);
        body[2] = ErrorContextCount;
        Put32(body[4..8], (uint)ErrorData.Length);
        ErrorData.Span.CopyTo(body[fixedSize..]);
        destination.Advance(size);
    }
}
