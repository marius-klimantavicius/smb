using System.Buffers;

namespace Smb.Kerberos;

// The pinned NDR dependency routes its XPRESS Huffman tag through HPACK.
internal static partial class PacHpackHuffman
{
    private struct Node
    {
        internal int Zero;
        internal int One;
        internal int Symbol;
    }

    private static readonly Node[] Prefixes = BuildPrefixes();

    internal static byte[] Decode(ReadOnlySpan<byte> compressed)
    {
        var result = new ArrayBufferWriter<byte>();
        int node = 0;
        int pending = 0;
        bool padding = true;
        foreach (byte current in compressed)
        {
            for (int bit = 7; bit >= 0; bit--)
            {
                bool one = (current & (1 << bit)) != 0;
                node = one ? Prefixes[node].One : Prefixes[node].Zero;
                if (node == 0)
                    throw new FormatException("Invalid PAC HPACK Huffman code.");
                pending++;
                padding &= one;
                int symbol = Prefixes[node].Symbol;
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
            throw new FormatException("Invalid PAC HPACK Huffman padding.");
        return result.WrittenSpan.ToArray();
    }

    private static Node[] BuildPrefixes()
    {
        Node[] result = new Node[512];
        int next = 1;
        for (int symbol = 0; symbol < Codes.Length; symbol++)
        {
            uint code = Codes[symbol];
            int node = 0;
            for (int bit = CodeLengths[symbol] - 1; bit >= 0; bit--)
            {
                ref int child = ref ((code & (1u << bit)) == 0 ? ref result[node].Zero : ref result[node].One);
                if (child == 0)
                    child = next++;
                node = child;
            }
            result[node].Symbol = symbol + 1;
        }
        return result;
    }
}
