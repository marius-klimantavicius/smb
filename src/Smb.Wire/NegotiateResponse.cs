using System.Buffers;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class NegotiateResponse
{
    public ushort SecurityMode { get; set; }
    public ushort DialectRevision { get; set; }
    public WireId ServerGuid { get; set; }
    public uint Capabilities { get; set; }
    public uint MaxTransactSize { get; set; }
    public uint MaxReadSize { get; set; }
    public uint MaxWriteSize { get; set; }
    public ulong SystemTime { get; set; }
    public ulong ServerStartTime { get; set; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; set; }
    public IReadOnlyList<NegotiateContext> Contexts { get; set; } = [];

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int fixedSize = 64;

        var contexts = Contexts;
        var contextCount = contexts.Count;
        var total = checked(fixedSize + SecurityBuffer.Length);
        var contextOffset = 0;
        if (DialectRevision == DialectSMB311)
        {
            contextOffset = Align8(total);
            total = contextOffset;
            for (var i = 0; i < contextCount; i++)
                total = checked(total + Align8(8 + contexts[i].Data.Length));
        }

        var body = Reserve(destination, total);
        Put16(body[..2], 65);
        Put16(body[2..4], SecurityMode);
        Put16(body[4..6], DialectRevision);
        Put16(body[6..8], (ushort)contextCount);

        var guid = ServerGuid;
        ((ReadOnlySpan<byte>)guid).CopyTo(body[8..24]);
        Put32(body[24..28], Capabilities);
        Put32(body[28..32], MaxTransactSize);
        Put32(body[32..36], MaxReadSize);
        Put32(body[36..40], MaxWriteSize);
        Put64(body[40..48], SystemTime);
        Put64(body[48..56], ServerStartTime);
        Put16(body[56..58], HeaderSize + fixedSize);
        Put16(body[58..60], (ushort)SecurityBuffer.Length);
        SecurityBuffer.Span.CopyTo(body[fixedSize..]);

        if (DialectRevision == DialectSMB311)
        {
            Put32(body[60..64], (uint)(HeaderSize + contextOffset));
            for (var i = 0; i < contextCount; i++)
            {
                var context = contexts[i];
                Put16(body[contextOffset..], context.Type);
                Put16(body[(contextOffset + 2)..], (ushort)context.Data.Length);
                context.Data.Span.CopyTo(body[(contextOffset + 8)..]);
                contextOffset += Align8(8 + context.Data.Length);
            }
        }

        destination.Advance(total);
    }
}
