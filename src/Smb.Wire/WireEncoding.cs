using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class WireFormatException : FormatException
{
    public WireFormatException(string message) : base(message) { }
}

public sealed class NtStatusException : Exception
{
    public uint Status { get; set; }
    public override string Message => $"ntstatus 0x{Status:X8}";

    public NtStatusException(uint status)
    {
        Status = status;
    }

    /// <summary>Creates the zero-valued wire error with status STATUS_SUCCESS.</summary>
    public NtStatusException() : this(0) { }
}

internal static class WireEncoding
{
    internal static ushort U16(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt16LittleEndian(source);
    internal static uint U32(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt32LittleEndian(source);
    internal static ulong U64(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt64LittleEndian(source);
    internal static void Put16(Span<byte> destination, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(destination, value);
    internal static void Put32(Span<byte> destination, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(destination, value);
    internal static void Put64(Span<byte> destination, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(destination, value);

    internal static Span<byte> Reserve(ArrayBufferWriter<byte> destination, int count)
    {
        var bytes = destination.GetSpan(count)[..count];
        bytes.Clear();
        return bytes;
    }

    internal static int Align8(int size) => checked((size + 7) & ~7);
}

[InlineArray(16)]
public struct WireId : IEquatable<WireId>
{
    private byte _first;

    public WireId(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 16)
            ThrowInvalidLength();

        bytes.CopyTo(this);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidLength() => throw new ArgumentException("A wire ID needs exactly 16 bytes.", nameof(bytes));
    }

    public readonly bool Equals(WireId other) => ((ReadOnlySpan<byte>)this).SequenceEqual(other);

    public override readonly bool Equals(object? obj) => obj is WireId other && Equals(other);

    public override readonly int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(this);
        return hash.ToHashCode();
    }

    public static bool operator ==(WireId left, WireId right) => left.Equals(right);
    public static bool operator !=(WireId left, WireId right) => !left.Equals(right);
}
