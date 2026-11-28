using System.Buffers;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class ErrorResponse
{
    public byte ErrorContextCount { get; set; }
    public ReadOnlyMemory<byte> ErrorData { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        _ = checked(destination.WrittenCount + 8 + ErrorData.Length);

        // Preserve the upstream append order when ErrorData shares the writer's backing array.
        Put16(destination.GetSpan(2), 9);
        destination.Advance(2);
        Put16(destination.GetSpan(2), ErrorContextCount);
        destination.Advance(2);
        Put32(destination.GetSpan(4), (uint)ErrorData.Length);
        destination.Advance(4);

        if (!ErrorData.IsEmpty)
        {
            ErrorData.Span.CopyTo(destination.GetSpan(ErrorData.Length));
            destination.Advance(ErrorData.Length);
        }
    }
}
