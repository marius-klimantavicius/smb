using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

internal static class NtlmCrypto
{
    internal static byte[] ComputeNtHash(ReadOnlySpan<byte> password)
    {
        Span<uint> state = stackalloc uint[] { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476 };
        int messageLength = password.Length;
        while (password.Length >= 64)
        {
            ProcessMd4Block(state, password[..64]);
            password = password[64..];
        }

        Span<byte> last = stackalloc byte[128];
        last.Clear();
        password.CopyTo(last);
        last[password.Length] = 0x80;
        int paddedLength = password.Length < 56 ? 64 : 128;
        BinaryPrimitives.WriteUInt64LittleEndian(last[(paddedLength - 8)..], (ulong)messageLength * 8);
        ProcessMd4Block(state, last[..64]);
        if (paddedLength == 128)
            ProcessMd4Block(state, last[64..]);
        CryptographicOperations.ZeroMemory(last);

        byte[] result = new byte[16];
        for (int index = 0; index < state.Length; index++)
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(index * 4), state[index]);
        return result;
    }

    internal static byte[] HmacMd5(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> first,
        ReadOnlySpan<byte> second,
        ReadOnlySpan<byte> third = default)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, key);
        hmac.AppendData(first);
        hmac.AppendData(second);
        hmac.AppendData(third);
        return hmac.GetHashAndReset();
    }

    internal static byte[] EncodeServerString(string value)
    {
        // The pinned server stores the low 16 bits of each Go rune.
        int runeCount = 0;
        foreach (Rune rune in value.EnumerateRunes())
            runeCount++;

        byte[] encoded = new byte[runeCount * 2];
        int offset = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            BinaryPrimitives.WriteUInt16LittleEndian(encoded.AsSpan(offset), unchecked((ushort)rune.Value));
            offset += 2;
        }
        return encoded;
    }

    internal static string DecodeServerString(ReadOnlySpan<byte> value)
    {
        // Decode each code unit separately, matching Go's WriteRune behavior.
        return string.Create(value.Length / 2, value.ToArray(), static (output, bytes) =>
        {
            for (int i = 0; i < output.Length; i++)
            {
                char character = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(i * 2));
                output[i] = char.IsSurrogate(character) ? '\uFFFD' : character;
            }
        });
    }

    private static void ProcessMd4Block(Span<uint> state, ReadOnlySpan<byte> block)
    {
        Span<uint> words = stackalloc uint[16];
        for (int index = 0; index < words.Length; index++)
            words[index] = BinaryPrimitives.ReadUInt32LittleEndian(block[(index * 4)..]);

        ReadOnlySpan<int> roundTwo = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        ReadOnlySpan<int> roundThree = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        ReadOnlySpan<int> shiftsOne = [3, 7, 11, 19];
        ReadOnlySpan<int> shiftsTwo = [3, 5, 9, 13];
        ReadOnlySpan<int> shiftsThree = [3, 9, 11, 15];

        (uint a, uint b, uint c, uint d) = (state[0], state[1], state[2], state[3]);
        unchecked
        {
            for (int index = 0; index < words.Length; index++)
            {
                uint next = BitOperations.RotateLeft(a + ((b & c) | (~b & d)) + words[index], shiftsOne[index % 4]);
                (a, b, c, d) = (d, next, b, c);
            }
            for (int index = 0; index < words.Length; index++)
            {
                uint next = BitOperations.RotateLeft(a + ((b & c) | (b & d) | (c & d)) + words[roundTwo[index]] + 0x5A827999, shiftsTwo[index % 4]);
                (a, b, c, d) = (d, next, b, c);
            }
            for (int index = 0; index < words.Length; index++)
            {
                uint next = BitOperations.RotateLeft(a + (b ^ c ^ d) + words[roundThree[index]] + 0x6ED9EBA1, shiftsThree[index % 4]);
                (a, b, c, d) = (d, next, b, c);
            }
            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
        }

        words.Clear();
    }
}

internal sealed class NtlmKeyStream : IDisposable
{
    private readonly byte[] state = new byte[256];
    private int first;
    private int second;

    internal NtlmKeyStream(ReadOnlySpan<byte> key)
    {
        for (int index = 0; index < state.Length; index++)
            state[index] = (byte)index;

        int other = 0;
        for (int index = 0; index < state.Length; index++)
        {
            other = (other + state[index] + key[index % key.Length]) & 255;
            (state[index], state[other]) = (state[other], state[index]);
        }
    }

    internal void Xor(ReadOnlySpan<byte> input, Span<byte> output)
    {
        for (int index = 0; index < input.Length; index++)
        {
            first = (first + 1) & 255;
            second = (second + state[first]) & 255;
            (state[first], state[second]) = (state[second], state[first]);
            output[index] = (byte)(input[index] ^ state[(state[first] + state[second]) & 255]);
        }
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(state);
}
