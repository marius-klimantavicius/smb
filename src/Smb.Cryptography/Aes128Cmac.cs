using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using Aes = System.Runtime.Intrinsics.X86.Aes;

namespace Smb.Cryptography;

// Used only for AES-128 SMB signing on CPUs with dedicated AES instructions.
internal sealed class Aes128Cmac : IDisposable
{
    private const int BlockSize = AesCmac.TagSize;
    private readonly Vector128<byte>[] _roundKeys = new Vector128<byte>[11];

    internal static bool IsSupported => Aes.IsSupported && Sse2.IsSupported;

    internal Aes128Cmac(ReadOnlySpan<byte> key)
    {
        _roundKeys[0] = Vector128.Create(key);
        _roundKeys[1] = Expand(_roundKeys[0], Aes.KeygenAssist(_roundKeys[0], 0x01));
        _roundKeys[2] = Expand(_roundKeys[1], Aes.KeygenAssist(_roundKeys[1], 0x02));
        _roundKeys[3] = Expand(_roundKeys[2], Aes.KeygenAssist(_roundKeys[2], 0x04));
        _roundKeys[4] = Expand(_roundKeys[3], Aes.KeygenAssist(_roundKeys[3], 0x08));
        _roundKeys[5] = Expand(_roundKeys[4], Aes.KeygenAssist(_roundKeys[4], 0x10));
        _roundKeys[6] = Expand(_roundKeys[5], Aes.KeygenAssist(_roundKeys[5], 0x20));
        _roundKeys[7] = Expand(_roundKeys[6], Aes.KeygenAssist(_roundKeys[6], 0x40));
        _roundKeys[8] = Expand(_roundKeys[7], Aes.KeygenAssist(_roundKeys[7], 0x80));
        _roundKeys[9] = Expand(_roundKeys[8], Aes.KeygenAssist(_roundKeys[8], 0x1b));
        _roundKeys[10] = Expand(_roundKeys[9], Aes.KeygenAssist(_roundKeys[9], 0x36));
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_roundKeys.AsSpan()));

    internal void HashMessage(ReadOnlySpan<byte> message, Span<byte> tag, ReadOnlySpan<byte> fullBlockKey,
        ReadOnlySpan<byte> partialBlockKey)
    {
        ReadOnlySpan<Vector128<byte>> keys = _roundKeys;
        var state = Vector128<byte>.Zero;
        while (message.Length > BlockSize)
        {
            state = Encrypt(state ^ Vector128.Create(message), keys);
            message = message[BlockSize..];
        }

        Vector128<byte> final;
        if (message.Length == BlockSize)
        {
            final = Vector128.Create(message) ^ Vector128.Create(fullBlockKey);
        }
        else
        {
            Span<byte> padded = stackalloc byte[BlockSize];
            padded.Clear();
            message.CopyTo(padded);
            padded[message.Length] = 0x80;
            final = Vector128.Create<byte>(padded) ^ Vector128.Create(partialBlockKey);
            CryptographicOperations.ZeroMemory(padded);
        }
        Encrypt(state ^ final, keys).CopyTo(tag);
    }

    private static Vector128<byte> Expand(Vector128<byte> key, Vector128<byte> assist)
    {
        // AES-128 applies the rotated and substituted last word, then XORs the preceding words.
        var words = key ^ Sse2.ShiftLeftLogical128BitLane(key, 4);
        words ^= Sse2.ShiftLeftLogical128BitLane(words, 8);
        return words ^ Sse2.Shuffle(assist.AsUInt32(), 0xff).AsByte();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> Encrypt(Vector128<byte> block, ReadOnlySpan<Vector128<byte>> keys)
    {
        block ^= keys[0];
        block = Aes.Encrypt(block, keys[1]);
        block = Aes.Encrypt(block, keys[2]);
        block = Aes.Encrypt(block, keys[3]);
        block = Aes.Encrypt(block, keys[4]);
        block = Aes.Encrypt(block, keys[5]);
        block = Aes.Encrypt(block, keys[6]);
        block = Aes.Encrypt(block, keys[7]);
        block = Aes.Encrypt(block, keys[8]);
        block = Aes.Encrypt(block, keys[9]);
        return Aes.EncryptLast(block, keys[10]);
    }
}
