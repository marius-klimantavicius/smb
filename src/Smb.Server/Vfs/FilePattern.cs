// Adapted from Go's path/filepath matcher.
// Copyright 2010 The Go Authors. All rights reserved.
// See notices/go-filepath.LICENSE for the license.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Text;

namespace Smb.Server.Vfs;

internal readonly struct FilePattern
{
    private static readonly FilePattern Star = new FilePattern("*"u8.ToArray());

    private readonly ReadOnlyMemory<byte> _bytes;

    public bool IsEmpty => _bytes.IsEmpty;

    public FilePattern(ReadOnlyMemory<byte> bytes)
    {
        _bytes = bytes;
    }

    public static FilePattern FromString(string pattern) => pattern == "*" ? Star : new FilePattern(Encoding.UTF8.GetBytes(pattern));

    public bool Matches(string name)
    {
        if (_bytes.Span.SequenceEqual("*"u8))
            return !name.Contains(Path.DirectorySeparatorChar);

        var capacity = Encoding.UTF8.GetMaxByteCount(name.Length);
        byte[]? rented = null;

        var buffer = capacity <= 1024 ? stackalloc byte[capacity] : (rented = ArrayPool<byte>.Shared.Rent(capacity));

        try
        {
            var length = Encoding.UTF8.GetBytes(name, buffer);
            return Matches(buffer[..length]);
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public bool Matches(ReadOnlySpan<byte> name)
    {
        var pattern = _bytes.Span;
        var separator = (byte)Path.DirectorySeparatorChar;
        var allowEscape = separator != '\\';
        while (!pattern.IsEmpty)
        {
            var stars = 0;
            while (stars < pattern.Length && pattern[stars] == '*')
                stars++;

            var star = stars > 0;
            pattern = pattern[stars..];
            if (pattern.IsEmpty)
                return !name.Contains(separator);

            var end = FindChunkEnd(pattern, allowEscape);
            var chunk = pattern[..end];
            pattern = pattern[end..];

            // Retry after every byte until the star would cross a separator. '?' and
            // classes may then start on a UTF-8 continuation byte.
            for (var start = 0; ; start++)
            {
                var consumed = MatchChunk(chunk, name[start..], separator, allowEscape);
                if (consumed >= 0 && (!pattern.IsEmpty || start + consumed == name.Length))
                {
                    name = name[(start + consumed)..];
                    break;
                }

                if (!star || start == name.Length || name[start] == separator)
                    return false;
            }
        }

        return name.IsEmpty;
    }

    private static int FindChunkEnd(ReadOnlySpan<byte> pattern, bool allowEscape)
    {
        var inClass = false;
        for (var i = 0; i < pattern.Length; i++)
        {
            switch (pattern[i])
            {
                case (byte)'\\' when allowEscape:
                    i++;
                    break;

                case (byte)'[':
                    inClass = true;
                    break;

                case (byte)']':
                    inClass = false;
                    break;

                case (byte)'*' when !inClass:
                    return i;
            }
        }

        return pattern.Length;
    }

    private int MatchChunk(ReadOnlySpan<byte> chunk, ReadOnlySpan<byte> name, byte separator, bool allowEscape)
    {
        var length = name.Length;
        var failed = false;
        while (!chunk.IsEmpty)
        {
            failed |= name.IsEmpty;

            var token = chunk[0];
            chunk = chunk[1..];

            // Finish parsing this chunk even after a mismatch. Later chunks are only
            // checked if matching reaches them.
            switch (token)
            {
                case (byte)'[':
                    var value = failed ? 0 : ReadNameRune(ref name);
                    failed |= !MatchClass(ref chunk, value, allowEscape);
                    break;

                case (byte)'?':
                    if (!failed)
                    {
                        failed = name[0] == separator;
                        ReadNameRune(ref name);
                    }

                    break;

                default:
                    if (token == '\\' && allowEscape)
                    {
                        if (chunk.IsEmpty)
                            throw new BadPatternException(_bytes.Span);

                        token = chunk[0];
                        chunk = chunk[1..];
                    }

                    if (!failed)
                    {
                        failed = name[0] != token;
                        name = name[1..];
                    }

                    break;
            }
        }

        return failed ? -1 : length - name.Length;
    }

    private bool MatchClass(ref ReadOnlySpan<byte> chunk, int value, bool allowEscape)
    {
        var negated = !chunk.IsEmpty && chunk[0] == '^';
        if (negated)
            chunk = chunk[1..];

        var matched = false;
        do
        {
            var lower = ReadClassRune(ref chunk, allowEscape);
            var upper = lower;
            if (chunk[0] == '-')
            {
                chunk = chunk[1..];
                upper = ReadClassRune(ref chunk, allowEscape);
            }

            matched |= lower <= value && value <= upper;
        } while (chunk[0] != ']');

        chunk = chunk[1..];
        return matched != negated;
    }

    private int ReadClassRune(ref ReadOnlySpan<byte> chunk, bool allowEscape)
    {
        if (chunk.IsEmpty || chunk[0] is (byte)'-' or (byte)']')
            ThrowBadPattern(_bytes);
        if (chunk[0] == '\\' && allowEscape)
            chunk = chunk[1..];
        if (Rune.DecodeFromUtf8(chunk, out var rune, out var length) != OperationStatus.Done || length == chunk.Length)
            ThrowBadPattern(_bytes);

        chunk = chunk[length..];
        return rune.Value;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadPattern(ReadOnlyMemory<byte> pattern) => throw new BadPatternException(pattern.Span);
    }

    private static int ReadNameRune(ref ReadOnlySpan<byte> name)
    {
        var status = Rune.DecodeFromUtf8(name, out var rune, out var length);
        name = name[(status == OperationStatus.Done ? length : 1)..];
        return status == OperationStatus.Done ? rune.Value : Rune.ReplacementChar.Value;
    }

    private sealed class BadPatternException : ArgumentException
    {
        public override string Message { get; }

        public BadPatternException(ReadOnlySpan<byte> pattern) : base(null, nameof(pattern)) => Message = $"vfs: bad search pattern {GoText.Quote(pattern)}: syntax error in pattern";
    }
}
