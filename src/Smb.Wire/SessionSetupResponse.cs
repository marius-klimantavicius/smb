using System.Buffers;

namespace Smb.Wire;

public sealed class SessionSetupResponse
{
    public ushort SessionFlags { get; set; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 8;

        var start = destination.WrittenCount;
        var b = WireEncoding.Reserve(destination, size + SecurityBuffer.Length);
        WireEncoding.Put16(b[0..2], 9);
        WireEncoding.Put16(b[2..4], SessionFlags);
        WireEncoding.Put16(b[4..6], (ushort)(start + size));
        WireEncoding.Put16(b[6..8], (ushort)SecurityBuffer.Length);
        SecurityBuffer.Span.CopyTo(b[size..]);
        destination.Advance(size + SecurityBuffer.Length);
    }
}