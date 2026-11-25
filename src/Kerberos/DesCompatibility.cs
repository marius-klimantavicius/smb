using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Smb.Kerberos;

// Compatibility for DES3 keys whose adjacent components cancel. The BCL
// rejects those keys at construction while Go's Kerberos profile accepts them.
internal static partial class DesCompatibility
{
    internal static bool IsRepeated(ReadOnlySpan<byte> key)
    {
        ulong first = BinaryPrimitives.ReadUInt64BigEndian(key) & 0xFEFEFEFEFEFEFEFE;
        ulong middle = BinaryPrimitives.ReadUInt64BigEndian(key[8..]) & 0xFEFEFEFEFEFEFEFE;
        ulong last = BinaryPrimitives.ReadUInt64BigEndian(key[16..]) & 0xFEFEFEFEFEFEFEFE;
        return first == middle || middle == last;
    }

    internal static byte[] TransformRepeated(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, bool encrypt)
    {
        if (input.Length % 8 != 0)
            throw new CryptographicException("Triple DES ciphertext must contain complete blocks.");
        ulong first = BinaryPrimitives.ReadUInt64BigEndian(key);
        ulong middle = BinaryPrimitives.ReadUInt64BigEndian(key[8..]);
        ulong remaining = ((first ^ middle) & 0xFEFEFEFEFEFEFEFE) == 0
            ? BinaryPrimitives.ReadUInt64BigEndian(key[16..]) : first;

        Span<ulong> roundKeys = stackalloc ulong[16];
        BuildRoundKeys(remaining, roundKeys);
        try
        {
            byte[] output = new byte[input.Length];
            ulong iv = 0;
            for (int offset = 0; offset < input.Length; offset += 8)
            {
                ulong block = BinaryPrimitives.ReadUInt64BigEndian(input[offset..]);
                ulong transformed;
                if (encrypt)
                {
                    transformed = TransformBlock(block ^ iv, roundKeys, true);
                    iv = transformed;
                }
                else
                {
                    transformed = TransformBlock(block, roundKeys, false) ^ iv;
                    iv = block;
                }
                BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(offset), transformed);
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(roundKeys));
        }
    }

    private static void BuildRoundKeys(ulong key, Span<ulong> roundKeys)
    {
        const uint mask = 0x0FFF_FFFF;
        ulong permuted = Permute(key, KeyPermutation);
        uint left = (uint)(permuted >> 28);
        uint right = (uint)permuted & mask;
        for (int index = 0; index < roundKeys.Length; index++)
        {
            int shift = Rotations[index];
            left = ((left << shift) | (left >> (28 - shift))) & mask;
            right = ((right << shift) | (right >> (28 - shift))) & mask;
            roundKeys[index] = Permute((ulong)left << 28 | right, RoundKeyPermutation);
        }
    }

    private static ulong TransformBlock(ulong block, ReadOnlySpan<ulong> keys, bool encrypt)
    {
        ulong initial = Permute(block, InitialPermutation);
        uint left = (uint)(initial >> 32);
        uint right = (uint)initial;
        for (int round = 0; round < keys.Length; round++)
        {
            ulong expanded = Permute(right, Expansion) ^ keys[encrypt ? round : keys.Length - 1 - round];
            uint value = 0;
            for (int box = 0; box < 8; box++)
            {
                int chunk = (int)((expanded >> (42 - 6 * box)) & 63);
                int row = (chunk & 32) / 16 | (chunk & 1);
                int column = (chunk >> 1) & 15;
                value = value << 4 | Substitutions[box * 64 + row * 16 + column];
            }
            (left, right) = (right, left ^ (uint)Permute(value, FeistelPermutation));
        }
        return Permute((ulong)right << 32 | left, FinalPermutation);
    }

    private static ulong Permute(ulong value, ReadOnlySpan<byte> indexes)
    {
        ulong result = 0;
        foreach (int index in indexes)
            result = result << 1 | ((value >> index) & 1);
        return result;
    }
}
