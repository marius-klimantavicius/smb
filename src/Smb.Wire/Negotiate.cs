using System.Buffers;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public readonly record struct NegotiateContext(ushort Type, ReadOnlyMemory<byte> Data);

public sealed class NegotiateRequest
{
    private ushort[] _dialects;
    private IReadOnlyList<NegotiateContext> _contexts;
    private ushort[]? _parsedDialects;
    private List<NegotiateContext>? _parsedContexts;

    public NegotiateRequest()
    {
        _dialects = _parsedDialects = [];
        _contexts = _parsedContexts = [];
    }

    public ushort SecurityMode { get; set; }
    public uint Capabilities { get; set; }
    public WireId ClientGuid { get; set; }

    public ushort[] Dialects
    {
        get => _dialects;
        set
        {
            _dialects = value ?? throw new ArgumentNullException(nameof(value));
            _parsedDialects = null;
        }
    }

    public IReadOnlyList<NegotiateContext> Contexts
    {
        get => _contexts;
        set
        {
            _contexts = value ?? throw new ArgumentNullException(nameof(value));
            _parsedContexts = null;
        }
    }

    public void Parse(ReadOnlyMemory<byte> body)
    {
        var bytes = body.Span;
        if (bytes.Length < 36)
            throw new WireFormatException($"wire: negotiate request needs 36 bytes, got {bytes.Length}");

        var structureSize = U16(bytes[..2]);
        if (structureSize != 36)
            throw new WireFormatException($"wire: negotiate request StructureSize = {structureSize}, want 36");

        var dialectCount = U16(bytes[2..4]);
        SecurityMode = U16(bytes[4..6]);
        Capabilities = U32(bytes[8..12]);
        ClientGuid = new WireId(bytes[12..28]);

        if (36 + dialectCount * 2 > bytes.Length)
            throw new WireFormatException($"wire: negotiate declares {dialectCount} dialects but body is {bytes.Length} bytes");

        // Reuse parser-owned storage. An assigned collection may be shared with the caller.
        if (_parsedDialects?.Length != dialectCount)
            _parsedDialects = new ushort[dialectCount];
        _dialects = _parsedDialects;

        var dialectOffset = 36;
        for (var i = 0; i < _dialects.Length; i++)
        {
            _dialects[i] = U16(bytes[dialectOffset..]);
            dialectOffset += 2;
        }

        var contexts = _parsedContexts ??= [];
        _contexts = contexts;
        contexts.Clear();
        if (!_dialects.AsSpan().Contains(DialectSMB311))
            return;

        long offset = (long)U32(bytes[28..32]) - HeaderSize;
        var count = U16(bytes[32..34]);
        for (var i = 0; i < count; i++)
        {
            if (offset < 0 || offset + 8 > bytes.Length)
                throw new WireFormatException("wire: negotiate context header truncated");

            var type = U16(bytes[(int)offset..]);
            var length = U16(bytes[((int)offset + 2)..]);
            var dataStart = offset + 8;
            var end = dataStart + length;
            if (end > bytes.Length)
                throw new WireFormatException("wire: negotiate context data truncated");

            contexts.Add(new(type, body.Slice((int)dataStart, length)));
            offset = (end + 7) & ~7L;
        }
    }
}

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
        var total = checked(fixedSize + SecurityBuffer.Length);
        var contextOffset = 0;
        if (DialectRevision == DialectSMB311)
        {
            contextOffset = Align8(total);
            total = contextOffset;
            foreach (var context in Contexts)
                total = checked(total + Align8(8 + context.Data.Length));
        }

        var body = Reserve(destination, total);
        Put16(body[..2], 65);
        Put16(body[2..4], SecurityMode);
        Put16(body[4..6], DialectRevision);
        Put16(body[6..8], (ushort)Contexts.Count);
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
            foreach (var context in Contexts)
            {
                Put16(body[contextOffset..], context.Type);
                Put16(body[(contextOffset + 2)..], (ushort)context.Data.Length);
                context.Data.Span.CopyTo(body[(contextOffset + 8)..]);
                contextOffset += Align8(8 + context.Data.Length);
            }
        }

        destination.Advance(total);
    }
}
