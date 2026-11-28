using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Smb.Wire;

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
                _ => (ArraySegment<NegotiateContext>?)null,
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
            ThrowShortRequest(bytes.Length);

        var structureSize = WireEncoding.U16(bytes[..2]);
        if (structureSize != 36)
            ThrowBadStructureSize(structureSize);

        var dialectCount = WireEncoding.U16(bytes[2..4]);
        SecurityMode = WireEncoding.U16(bytes[4..6]);
        Capabilities = WireEncoding.U32(bytes[8..12]);
        ClientGuid = new WireId(bytes[12..28]);

        if (36 + dialectCount * 2 > bytes.Length)
            ThrowTruncatedDialects(dialectCount, bytes.Length);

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
            offers.Span[i] = WireEncoding.U16(bytes[dialectOffset..]);
            dialectOffset += 2;
        }

        if (previousStorage != _dialectStorage)
            offers.Span[..previousStorage.Count].CopyTo(previousStorage.AsSpan());

        RefreshDialectArrays(offers.Span);

        var offset = (long)WireEncoding.U32(bytes[28..32]) - WireConstants.HeaderSize;
        var count = offers.Span.Contains(WireConstants.DialectSMB311) ? WireEncoding.U16(bytes[32..34]) : 0;
        ParseContexts(body, bytes, offset, count, dataViews);
        return offers;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest(int length) => throw new WireFormatException($"wire: negotiate request needs 36 bytes, got {length}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: negotiate request StructureSize = {structureSize}, want 36");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTruncatedDialects(ushort dialectCount, int bodyLength) => throw new WireFormatException($"wire: negotiate declares {dialectCount} dialects but body is {bodyLength} bytes");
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

    private void ParseContexts(ReadOnlyMemory<byte> body, ReadOnlySpan<byte> bytes, long offset, int count, List<Memory<byte>>? dataViews)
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
                _contexts = storage.Offset == 0 && parsed == storage.Array!.Length ? (IReadOnlyList<NegotiateContext>)storage.Array : storage.Slice(0, parsed);

            _contextStorage = storage;
        }
    }

    private static NegotiateContext ReadContext(ReadOnlyMemory<byte> body, ReadOnlySpan<byte> bytes, ref long offset, List<Memory<byte>>? dataViews)
    {
        if (offset < 0 || offset + 8 > bytes.Length)
            ThrowTruncatedContextHeader();

        var type = WireEncoding.U16(bytes[(int)offset..]);
        var length = WireEncoding.U16(bytes[((int)offset + 2)..]);
        var dataStart = offset + 8;
        var end = dataStart + length;
        if (end > bytes.Length)
            ThrowTruncatedContextData();

        offset = (end + 7) & ~7L;

        var data = body.Slice((int)dataStart, length);

        // The parse entry point supplying dataViews takes a writable body.
        dataViews?.Add(MemoryMarshal.AsMemory(data));
        return new NegotiateContext(type, data);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTruncatedContextHeader() => throw new WireFormatException("wire: negotiate context header truncated");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTruncatedContextData() => throw new WireFormatException("wire: negotiate context data truncated");
    }
}