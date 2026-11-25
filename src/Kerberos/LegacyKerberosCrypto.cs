using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

internal static class LegacyKerberosCrypto
{
    internal static byte[] Rc4(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        Span<byte> state = stackalloc byte[256];
        for (int i = 0; i < state.Length; i++)
            state[i] = (byte)i;

        int second = 0;
        for (int first = 0; first < state.Length; first++)
        {
            second = (second + state[first] + key[first % key.Length]) & 0xFF;
            (state[first], state[second]) = (state[second], state[first]);
        }

        byte[] output = new byte[input.Length];
        int index = 0;
        second = 0;
        for (int i = 0; i < input.Length; i++)
        {
            index = (index + 1) & 0xFF;
            second = (second + state[index]) & 0xFF;
            (state[index], state[second]) = (state[second], state[index]);
            output[i] = (byte)(input[i] ^ state[(state[index] + state[second]) & 0xFF]);
        }

        CryptographicOperations.ZeroMemory(state);
        return output;
    }

    internal static byte[] Rc4StringToKey(string password)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(password);
        byte[] bytes = new byte[checked(utf8.Length * 2)];
        try
        {
            // The Go implementation indexes runes using their UTF-8 byte offset.
            for (int index = 0; index < utf8.Length;)
            {
                Rune.DecodeFromUtf8(utf8.AsSpan(index), out Rune rune, out int consumed);
                if (rune.Value is > 0xFFFF and < 0x100000)
                    throw new ArgumentException("The character could not be encoded.", nameof(password));
                // The Go encoder reads the first two bytes of the hexadecimal
                // code point. A six-digit value therefore drops its last byte.
                int codePoint = rune.Value <= 0xFFFF ? rune.Value : rune.Value >> 8;
                BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(index * 2), (ushort)codePoint);
                index += consumed;
            }
            return Md4(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static byte[] Md4(ReadOnlySpan<byte> input)
    {
        byte[] padding = new byte[checked((input.Length + 72) / 64 * 64)];
        input.CopyTo(padding);
        padding[input.Length] = 0x80;
        BinaryPrimitives.WriteUInt64LittleEndian(padding.AsSpan(padding.Length - 8), (ulong)input.Length * 8);

        Span<uint> state = stackalloc uint[] { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476 };
        Span<uint> working = stackalloc uint[4];
        Span<uint> words = stackalloc uint[16];
        ReadOnlySpan<int> roundOne = [3, 7, 11, 19];
        ReadOnlySpan<int> roundTwo = [3, 5, 9, 13];
        ReadOnlySpan<int> roundThree = [3, 9, 11, 15];
        ReadOnlySpan<int> roundThreeOrder = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (int offset = 0; offset < padding.Length; offset += 64)
        {
            for (int index = 0; index < words.Length; index++)
                words[index] = BinaryPrimitives.ReadUInt32LittleEndian(padding.AsSpan(offset + index * 4));
            state.CopyTo(working);

            for (int step = 0; step < 48; step++)
            {
                int index = (4 - step % 4) % 4;
                uint b = working[(index + 1) % 4];
                uint c = working[(index + 2) % 4];
                uint d = working[(index + 3) % 4];
                int word = step % 16;
                uint a = working[index];
                working[index] = step switch
                {
                    < 16 => BitOperations.RotateLeft(a + ((b & c) | (~b & d)) + words[word], roundOne[step % 4]),
                    < 32 => BitOperations.RotateLeft(a + ((b & c) | (b & d) | (c & d))
                        + words[(word % 4) * 4 + word / 4] + 0x5A827999, roundTwo[step % 4]),
                    _ => BitOperations.RotateLeft(a + (b ^ c ^ d) + words[roundThreeOrder[word]] + 0x6ED9EBA1,
                        roundThree[step % 4])
                };
            }
            for (int index = 0; index < state.Length; index++)
                state[index] += working[index];
        }

        CryptographicOperations.ZeroMemory(padding);
        byte[] digest = new byte[16];
        for (int index = 0; index < state.Length; index++)
            BinaryPrimitives.WriteUInt32LittleEndian(digest.AsSpan(index * 4), state[index]);
        return digest;
    }
}
