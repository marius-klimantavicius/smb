using System.Buffers;
using System.Runtime.InteropServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public readonly record struct NegotiateContext
{
    public ushort Type { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public NegotiateContext(ushort Type, ReadOnlyMemory<byte> Data)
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

public sealed class NegotiateRequest
{
    private ArraySegment<ushort> _dialectStorage = ArraySegment<ushort>.Empty;
    private int _dialectCount;
    private int _longestDialectCount;
    private ushort[]? _longestDialectArray;
    private ushort[]? _shortDialectArray;
    private IReadOnlyList<NegotiateContext> _contexts = Array.Empty<NegotiateContext>();
    private ArraySegment<NegotiateContext>? _contextStorage;

    public ushort SecurityMode { get; set; }
    public uint Capabilities { get; set; }
    public WireId ClientGuid { get; set; }

    public ushort[] Dialects
    {
        get
        {
            if (_dialectCount == _dialectStorage.Array!.Length)
                return _dialectStorage.Array;
            if (_dialectCount == _longestDialectCount)
                return _longestDialectArray ??= DialectView.ToArray();
            return _shortDialectArray ??= DialectView.ToArray();
        }
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            SetDialectStorage(value, value.Length);
        }
    }

    /// <summary>The current writable dialect slice. A retained view keeps its original length.</summary>
    public Memory<ushort> DialectView => _dialectStorage.AsMemory()[.._dialectCount];

    public IReadOnlyList<NegotiateContext> Contexts
    {
        get => _contexts;
        set
        {
            _contexts = value ?? throw new ArgumentNullException(nameof(value));
            _contextStorage = value switch
            {
                NegotiateContext[] array => new ArraySegment<NegotiateContext>(array),
                ArraySegment<NegotiateContext> { Array: not null } segment => segment,
                _ => (ArraySegment<NegotiateContext>?)null
            };
        }
    }

    /// <summary>Uses the first <paramref name="count"/> entries as the current dialects and the
    /// whole segment as capacity for later parses. A larger offer grows into a new array.</summary>
    public void SetDialectStorage(ArraySegment<ushort> storage, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, storage.Count);
        _dialectStorage = storage.Array is null ? ArraySegment<ushort>.Empty : storage;
        _dialectCount = count;
        _longestDialectCount = count;
        _longestDialectArray = null;
        _shortDialectArray = null;
    }

    /// <summary>Uses the first <paramref name="count"/> contexts as the current offer and
    /// retains the entire segment for reuse when parsing the next offer.</summary>
    public void SetContextStorage(ArraySegment<NegotiateContext> storage, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, storage.Count);
        if (storage.Array is null)
            storage = ArraySegment<NegotiateContext>.Empty;
        _contextStorage = storage;
        _contexts = storage.Slice(0, count);
    }

    public void Parse(ReadOnlyMemory<byte> body) => ParseWithDialectView(body);

    /// <summary>Parses the full offer and returns its dialects as a writable slice of the receiver's storage.</summary>
    public Memory<ushort> ParseWithDialectView(ReadOnlyMemory<byte> body) => ParseCore(body, null);

    /// <summary>Parses the request body and returns a writable payload slice for each context in wire order.</summary>
    /// <remarks>
    /// Each slice is bounded to the declared payload length, including empty payloads. Edits are visible in
    /// the supplied body and its parsed <see cref="NegotiateContext.Data"/>. The returned slices stay with
    /// that body when this request is parsed again. Keep the body storage available while using the slices.
    /// </remarks>
    public IReadOnlyList<Memory<byte>> ParseWithContextDataViews(Memory<byte> body)
    {
        var dataViews = new List<Memory<byte>>();
        ParseCore(body, dataViews);
        return dataViews;
    }

    private Memory<ushort> ParseCore(ReadOnlyMemory<byte> body, List<Memory<byte>>? dataViews)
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

        var previousStorage = _dialectStorage;
        if (dialectCount > previousStorage.Count)
        {
            // Go appends one dialect at a time. Only the final allocation escapes this parse.
            var capacity = previousStorage.Count;
            do
                capacity = (int)GoSliceGrowth.AppendOne(capacity, sizeof(ushort));
            while (capacity < dialectCount);
            _dialectStorage = new ArraySegment<ushort>(new ushort[capacity]);
        }
        var offers = _dialectStorage.AsMemory()[..dialectCount];
        var dialectOffset = 36;
        for (var i = 0; i < dialectCount; i++)
        {
            offers.Span[i] = U16(bytes[dialectOffset..]);
            dialectOffset += 2;
        }

        if (previousStorage != _dialectStorage)
            offers.Span[..previousStorage.Count].CopyTo(previousStorage.AsSpan());
        RefreshDialectArrays(offers.Span);

        var offset = (long)U32(bytes[28..32]) - HeaderSize;
        var count = offers.Span.Contains(DialectSMB311) ? U16(bytes[32..34]) : 0;
        ParseContexts(body, bytes, offset, count, dataViews);
        return offers;
    }

    private void RefreshDialectArrays(ReadOnlySpan<ushort> offers)
    {
        // Exact-length arrays returned by Dialects keep their identity across compatible reparses.
        if (_longestDialectArray is { } longest)
            offers[..Math.Min(longest.Length, offers.Length)].CopyTo(longest);
        if (_shortDialectArray is { } shorter)
            offers[..Math.Min(shorter.Length, offers.Length)].CopyTo(shorter);
        if (_dialectCount != offers.Length)
            _shortDialectArray = null;
        if (offers.Length > _longestDialectCount)
        {
            _longestDialectCount = offers.Length;
            _longestDialectArray = null;
        }
        _dialectCount = offers.Length;
    }

    private void ParseContexts(ReadOnlyMemory<byte> body, ReadOnlySpan<byte> bytes, long offset, int count,
        List<Memory<byte>>? dataViews)
    {
        if (_contextStorage is null && _contexts is IList<NegotiateContext> { IsReadOnly: false } writable)
        {
            writable.Clear();
            for (var i = 0; i < count; i++)
                writable.Add(ReadContext(body, bytes, ref offset, dataViews));
            return;
        }

        var storage = _contextStorage ?? new ArraySegment<NegotiateContext>(Array.Empty<NegotiateContext>());
        var parsed = 0;
        try
        {
            for (; parsed < count; parsed++)
            {
                var context = ReadContext(body, bytes, ref offset, dataViews);
                if (parsed == storage.Count)
                {
                    // Go's context is a type word followed by the three words of a byte slice.
                    var capacity = (int)GoSliceGrowth.AppendOne(parsed, 4 * IntPtr.Size, containsPointers: true);
                    var grown = new NegotiateContext[capacity];
                    storage.AsSpan().CopyTo(grown);
                    storage = new ArraySegment<NegotiateContext>(grown);
                }
                storage[parsed] = context;
            }
        }
        finally
        {
            if (_contextStorage != storage || _contexts.Count != parsed)
                _contexts = storage.Offset == 0 && parsed == storage.Array!.Length
                    ? (IReadOnlyList<NegotiateContext>)storage.Array
                    : storage.Slice(0, parsed);
            _contextStorage = storage;
        }
    }

    private static NegotiateContext ReadContext(ReadOnlyMemory<byte> body, ReadOnlySpan<byte> bytes, ref long offset,
        List<Memory<byte>>? dataViews)
    {
        if (offset < 0 || offset + 8 > bytes.Length)
            throw new WireFormatException("wire: negotiate context header truncated");

        var type = U16(bytes[(int)offset..]);
        var length = U16(bytes[((int)offset + 2)..]);
        var dataStart = offset + 8;
        var end = dataStart + length;
        if (end > bytes.Length)
            throw new WireFormatException("wire: negotiate context data truncated");

        offset = (end + 7) & ~7L;
        var data = body.Slice((int)dataStart, length);
        // The parse entry point supplying dataViews takes a writable body.
        dataViews?.Add(MemoryMarshal.AsMemory(data));
        return new NegotiateContext(type, data);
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
