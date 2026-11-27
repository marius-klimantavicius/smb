using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Smb.Authentication;

internal static class NtlmCrypto
{
    internal static byte[] ComputeNtHash(ReadOnlySpan<byte> password)
    {
        Span<uint> state = stackalloc uint[] { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476 };
        var messageLength = password.Length;
        while (password.Length >= 64)
        {
            ProcessMd4Block(state, password[..64]);
            password = password[64..];
        }

        Span<byte> last = stackalloc byte[128];
        last.Clear();
        password.CopyTo(last);
        last[password.Length] = 0x80;
        var paddedLength = password.Length < 56 ? 64 : 128;
        BinaryPrimitives.WriteUInt64LittleEndian(last[(paddedLength - 8)..], (ulong)messageLength * 8);
        ProcessMd4Block(state, last[..64]);
        if (paddedLength == 128)
            ProcessMd4Block(state, last[64..]);
        CryptographicOperations.ZeroMemory(last);

        var result = new byte[16];
        for (var index = 0; index < state.Length; index++)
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

    private static void ProcessMd4Block(Span<uint> state, ReadOnlySpan<byte> block)
    {
        Span<uint> words = stackalloc uint[16];
        for (var index = 0; index < words.Length; index++)
            words[index] = BinaryPrimitives.ReadUInt32LittleEndian(block[(index * 4)..]);

        ReadOnlySpan<int> roundTwo = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        ReadOnlySpan<int> roundThree = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        ReadOnlySpan<int> shiftsOne = [3, 7, 11, 19];
        ReadOnlySpan<int> shiftsTwo = [3, 5, 9, 13];
        ReadOnlySpan<int> shiftsThree = [3, 9, 11, 15];

        (var a, var b, var c, var d) = (state[0], state[1], state[2], state[3]);
        unchecked
        {
            for (var index = 0; index < words.Length; index++)
            {
                var next = BitOperations.RotateLeft(a + ((b & c) | (~b & d)) + words[index], shiftsOne[index % 4]);
                (a, b, c, d) = (d, next, b, c);
            }
            for (var index = 0; index < words.Length; index++)
            {
                var next = BitOperations.RotateLeft(a + ((b & c) | (b & d) | (c & d)) + words[roundTwo[index]] + 0x5A827999, shiftsTwo[index % 4]);
                (a, b, c, d) = (d, next, b, c);
            }
            for (var index = 0; index < words.Length; index++)
            {
                var next = BitOperations.RotateLeft(a + (b ^ c ^ d) + words[roundThree[index]] + 0x6ED9EBA1, shiftsThree[index % 4]);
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
    private readonly byte[] _state = new byte[256];
    private int _first;
    private int _second;

    internal NtlmKeyStream(ReadOnlySpan<byte> key)
    {
        for (var index = 0; index < _state.Length; index++)
            _state[index] = (byte)index;

        var other = 0;
        for (var index = 0; index < _state.Length; index++)
        {
            other = (other + _state[index] + key[index % key.Length]) & 255;
            (_state[index], _state[other]) = (_state[other], _state[index]);
        }
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_state);

    internal void Xor(ReadOnlySpan<byte> input, Span<byte> output)
    {
        for (var index = 0; index < input.Length; index++)
        {
            _first = (_first + 1) & 255;
            _second = (_second + _state[_first]) & 255;
            (_state[_first], _state[_second]) = (_state[_second], _state[_first]);
            output[index] = (byte)(input[index] ^ _state[(_state[_first] + _state[_second]) & 255]);
        }
    }
}
