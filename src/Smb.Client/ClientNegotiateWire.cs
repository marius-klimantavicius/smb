using Smb.Wire;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientNegotiateWire
{
    internal static byte[] EncodeRequest(ushort securityMode, uint capabilities, WireId clientGuid,
        ReadOnlySpan<ushort> dialects, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        var fixedEnd = 36 + 2 * dialects.Length;
        var packet = Request(36, ContextListLength(fixedEnd, contexts));
        var body = packet.Body();
        Put16(body[2..], checked((ushort)dialects.Length));
        Put16(body[4..], securityMode);
        Put32(body[8..], capabilities);
        ((ReadOnlySpan<byte>)clientGuid).CopyTo(body[12..28]);
        Put32(body[28..], WriteContexts(body, fixedEnd, contexts, false));
        Put16(body[32..], checked((ushort)(contexts?.Count ?? 0)));
        for (var i = 0; i < dialects.Length; i++)
            Put16(body[(36 + i * 2)..], dialects[i]);
        return packet;
    }

    internal static ClientNegotiateRequest DecodeRequest(ReadOnlyMemory<byte> body)
    {
        const string format = "negotiate request";
        var bytes = body.Span;
        Check(bytes, 36, 36, format);
        var contextsOffset = U32(bytes[28..]);
        var contextsCount = U16(bytes[32..]);
        var count = U16(bytes[2..]);
        ReadOnlyMemory<byte> contexts = default;
        if ((contextsOffset & 7) != 0 || contextsOffset > body.Length + 36 || 36 + count * 2 > body.Length)
            throw Broken(format);
        // The pinned request accessor subtracts the request's fixed-body size.
        if (contextsOffset >= 36)
            contexts = body[((int)contextsOffset - 36)..];

        var dialects = new ushort[count];
        for (var i = 0; i < count; i++)
            dialects[i] = U16(bytes[(36 + i * 2)..]);
        return new ClientNegotiateRequest(U16(bytes[4..]), U32(bytes[8..]), new WireId(bytes[12..28]), body[28..36],
            dialects, contextsOffset, contextsCount, contexts);
    }

    internal static byte[] EncodeHashContext(ReadOnlySpan<ushort> algorithms, ReadOnlySpan<byte> salt)
    {
        var dataLength = 4 + 2 * algorithms.Length + salt.Length;
        var bytes = new byte[8 + dataLength];
        Span<byte> fields = bytes;
        Put16(fields, CtxPreauthIntegrity);
        Put16(fields[2..], checked((ushort)dataLength));
        Put16(fields[8..], checked((ushort)algorithms.Length));
        Put16(fields[10..], checked((ushort)salt.Length));
        for (var i = 0; i < algorithms.Length; i++)
            Put16(fields[(12 + i * 2)..], algorithms[i]);
        salt.CopyTo(fields[(12 + 2 * algorithms.Length)..]);
        return bytes;
    }

    internal static ClientHashContext DecodeHashContext(ReadOnlyMemory<byte> data)
    {
        const string format = "hash context data";
        var bytes = data.Span;
        Need(bytes, 4, format);
        var count = U16(bytes);
        var saltLength = U16(bytes[2..]);
        var saltOffset = 4 + count * 2;
        if (saltOffset + saltLength > bytes.Length)
            throw Broken(format);
        var algorithms = new ushort[count];
        for (var i = 0; i < count; i++)
            algorithms[i] = U16(bytes[(4 + i * 2)..]);
        return new ClientHashContext(algorithms, data.Slice(saltOffset, saltLength));
    }

    internal static byte[] EncodeCipherContext(ReadOnlySpan<ushort> ciphers)
    {
        var dataLength = 2 + 2 * ciphers.Length;
        var bytes = new byte[8 + dataLength];
        Span<byte> fields = bytes;
        Put16(fields, CtxEncryption);
        Put16(fields[2..], checked((ushort)dataLength));
        Put16(fields[8..], checked((ushort)ciphers.Length));
        for (var i = 0; i < ciphers.Length; i++)
            Put16(fields[(10 + i * 2)..], ciphers[i]);
        return bytes;
    }

    internal static ushort[] DecodeCipherContext(ReadOnlySpan<byte> bytes)
    {
        const string format = "cipher context data";
        Need(bytes, 2, format);
        var count = U16(bytes);
        Need(bytes, 2 + count * 2, format);
        var ciphers = new ushort[count];
        for (var i = 0; i < count; i++)
            ciphers[i] = U16(bytes[(2 + i * 2)..]);
        return ciphers;
    }

    internal static ClientNegotiateContext DecodeContext(ReadOnlyMemory<byte> bytes)
    {
        const string format = "negotiate context";
        Need(bytes.Span, 8, format);
        var length = U16(bytes.Span[2..]);
        Need(bytes.Span, 8 + length, format);
        return new ClientNegotiateContext(U16(bytes.Span), bytes.Slice(8, length));
    }
}

internal readonly record struct ClientNegotiateRequest
{
    public ushort SecurityMode { get; init; }
    public uint Capabilities { get; init; }
    public WireId ClientGuid { get; init; }
    public ReadOnlyMemory<byte> ClientStartTime { get; init; }
    public ushort[] Dialects { get; init; }
    public uint ContextOffset { get; init; }
    public ushort ContextCount { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientNegotiateRequest(
        ushort SecurityMode,
        uint Capabilities,
        WireId ClientGuid,
        ReadOnlyMemory<byte> ClientStartTime,
        ushort[] Dialects,
        uint ContextOffset,
        ushort ContextCount,
        ReadOnlyMemory<byte> Contexts)
    {
        this.SecurityMode = SecurityMode;
        this.Capabilities = Capabilities;
        this.ClientGuid = ClientGuid;
        this.ClientStartTime = ClientStartTime;
        this.Dialects = Dialects;
        this.ContextOffset = ContextOffset;
        this.ContextCount = ContextCount;
        this.Contexts = Contexts;
    }

    public void Deconstruct(
        out ushort SecurityMode,
        out uint Capabilities,
        out WireId ClientGuid,
        out ReadOnlyMemory<byte> ClientStartTime,
        out ushort[] Dialects,
        out uint ContextOffset,
        out ushort ContextCount,
        out ReadOnlyMemory<byte> Contexts)
    {
        SecurityMode = this.SecurityMode;
        Capabilities = this.Capabilities;
        ClientGuid = this.ClientGuid;
        ClientStartTime = this.ClientStartTime;
        Dialects = this.Dialects;
        ContextOffset = this.ContextOffset;
        ContextCount = this.ContextCount;
        Contexts = this.Contexts;
    }
}

internal readonly record struct ClientNegotiateContext
{
    public ushort Type { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    internal int Next => Align8(8 + Data.Length);

    public ClientNegotiateContext(ushort Type, ReadOnlyMemory<byte> Data)
    {
        this.Type = Type;
        this.Data = Data;
    }

    public void Deconstruct(out ushort Type, out ReadOnlyMemory<byte> Data)
    {
        Type = this.Type;
        Data = this.Data;
    }
}

internal readonly record struct ClientHashContext
{
    public ushort[] Algorithms { get; init; }
    public ReadOnlyMemory<byte> Salt { get; init; }

    public ClientHashContext(ushort[] Algorithms, ReadOnlyMemory<byte> Salt)
    {
        this.Algorithms = Algorithms;
        this.Salt = Salt;
    }

    public void Deconstruct(out ushort[] Algorithms, out ReadOnlyMemory<byte> Salt)
    {
        Algorithms = this.Algorithms;
        Salt = this.Salt;
    }
}
