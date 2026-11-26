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
    private readonly Vector128<byte>[] roundKeys = new Vector128<byte>[11];

    internal static bool IsSupported => Aes.IsSupported && Sse2.IsSupported;

    internal Aes128Cmac(ReadOnlySpan<byte> key)
    {
        roundKeys[0] = Vector128.Create(key);
        roundKeys[1] = Expand(roundKeys[0], Aes.KeygenAssist(roundKeys[0], 0x01));
        roundKeys[2] = Expand(roundKeys[1], Aes.KeygenAssist(roundKeys[1], 0x02));
        roundKeys[3] = Expand(roundKeys[2], Aes.KeygenAssist(roundKeys[2], 0x04));
        roundKeys[4] = Expand(roundKeys[3], Aes.KeygenAssist(roundKeys[3], 0x08));
        roundKeys[5] = Expand(roundKeys[4], Aes.KeygenAssist(roundKeys[4], 0x10));
        roundKeys[6] = Expand(roundKeys[5], Aes.KeygenAssist(roundKeys[5], 0x20));
        roundKeys[7] = Expand(roundKeys[6], Aes.KeygenAssist(roundKeys[6], 0x40));
        roundKeys[8] = Expand(roundKeys[7], Aes.KeygenAssist(roundKeys[7], 0x80));
        roundKeys[9] = Expand(roundKeys[8], Aes.KeygenAssist(roundKeys[8], 0x1b));
        roundKeys[10] = Expand(roundKeys[9], Aes.KeygenAssist(roundKeys[9], 0x36));
    }

    internal void HashMessage(ReadOnlySpan<byte> message, Span<byte> tag, ReadOnlySpan<byte> fullBlockKey,
        ReadOnlySpan<byte> partialBlockKey)
    {
        ReadOnlySpan<Vector128<byte>> keys = roundKeys;
        Vector128<byte> state = Vector128<byte>.Zero;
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

    public void Dispose() => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(roundKeys.AsSpan()));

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
