using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Kerberos;

// The pinned NDR dependency routes its XPRESS Huffman tag through HPACK.
internal static partial class PacHpackHuffman
{
    private static readonly Node[] Prefixes = BuildPrefixes();

    internal static byte[] Decode(ReadOnlySpan<byte> compressed)
    {
        var result = new ArrayBufferWriter<byte>();
        var node = 0;
        var pending = 0;
        var padding = true;
        foreach (var current in compressed)
        {
            for (var bit = 7; bit >= 0; bit--)
            {
                var one = (current & (1 << bit)) != 0;
                node = one ? Prefixes[node].One : Prefixes[node].Zero;
                if (node == 0)
                    ThrowInvalidCode();

                pending++;
                padding &= one;

                var symbol = Prefixes[node].Symbol;
                if (symbol != 0)
                {
                    result.GetSpan(1)[0] = (byte)(symbol - 1);
                    result.Advance(1);
                    node = 0;
                    pending = 0;
                    padding = true;
                }
            }
        }

        if (pending > 7 || !padding)
            ThrowInvalidPadding();

        return result.WrittenSpan.ToArray();

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidCode() => throw new FormatException("Invalid PAC HPACK Huffman code.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidPadding() => throw new FormatException("Invalid PAC HPACK Huffman padding.");
    }

    private static Node[] BuildPrefixes()
    {
        var result = new Node[512];
        var next = 1;
        for (var symbol = 0; symbol < Codes.Length; symbol++)
        {
            var code = Codes[symbol];
            var node = 0;
            for (var bit = CodeLengths[symbol] - 1; bit >= 0; bit--)
            {
                ref var child = ref ((code & (1u << bit)) == 0 ? ref result[node].Zero : ref result[node].One);
                if (child == 0)
                    child = next++;

                node = child;
            }

            result[node].Symbol = symbol + 1;
        }

        return result;
    }

    private struct Node
    {
        internal int Zero;
        internal int One;
        internal int Symbol;
    }
}
