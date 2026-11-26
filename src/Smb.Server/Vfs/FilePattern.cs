// Adapted from Go's path/filepath matcher.
// Copyright 2010 The Go Authors. All rights reserved.
// See notices/go-filepath.LICENSE for the license.

using System.Buffers;
using System.Text;

namespace Smb.Server.Vfs;

internal static class FilePattern
{
    public static Predicate<string> Compile(string pattern)
    {
        if (pattern == "*")
            return static name => !name.Contains(Path.DirectorySeparatorChar);

        byte[] utf8Pattern = Encoding.UTF8.GetBytes(pattern);
        return name => Matches(utf8Pattern, name, pattern);
    }

    internal static Func<ReadOnlySpan<byte>, bool> CompileUtf8(string pattern)
    {
        byte[] utf8Pattern = Encoding.UTF8.GetBytes(pattern);
        return name => Matches(utf8Pattern, name, pattern);
    }

    private static bool Matches(ReadOnlySpan<byte> pattern, string name, string originalPattern)
    {
        int capacity = Encoding.UTF8.GetMaxByteCount(name.Length);
        byte[]? rented = null;
        Span<byte> buffer = capacity <= 1024
            ? stackalloc byte[capacity]
            : (rented = ArrayPool<byte>.Shared.Rent(capacity));

        try
        {
            int length = Encoding.UTF8.GetBytes(name, buffer);
            return Matches(pattern, buffer[..length], originalPattern);
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static bool Matches(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name, string originalPattern)
    {
        byte separator = (byte)Path.DirectorySeparatorChar;
        bool allowEscape = separator != '\\';
        while (!pattern.IsEmpty)
        {
            int stars = 0;
            while (stars < pattern.Length && pattern[stars] == '*')
                stars++;
            bool star = stars > 0;
            pattern = pattern[stars..];
            if (pattern.IsEmpty)
                return !name.Contains(separator);

            int end = FindChunkEnd(pattern, allowEscape);
            ReadOnlySpan<byte> chunk = pattern[..end];
            pattern = pattern[end..];

            // Retry after every byte until the star would cross a separator. '?' and
            // classes may then start on a UTF-8 continuation byte.
            for (int start = 0; ; start++)
            {
                int consumed = MatchChunk(chunk, name[start..], separator, allowEscape, originalPattern);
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
        bool inClass = false;
        for (int i = 0; i < pattern.Length; i++)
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

    private static int MatchChunk(ReadOnlySpan<byte> chunk, ReadOnlySpan<byte> name, byte separator,
        bool allowEscape, string originalPattern)
    {
        int length = name.Length;
        bool failed = false;
        while (!chunk.IsEmpty)
        {
            failed |= name.IsEmpty;
            byte token = chunk[0];
            chunk = chunk[1..];

            // Finish parsing this chunk even after a mismatch. Later chunks are only
            // checked if matching reaches them.
            switch (token)
            {
                case (byte)'[':
                    int value = failed ? 0 : ReadNameRune(ref name);
                    failed |= !MatchClass(ref chunk, value, allowEscape, originalPattern);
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
                            throw new BadPatternException(originalPattern);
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

    private static bool MatchClass(ref ReadOnlySpan<byte> chunk, int value, bool allowEscape, string originalPattern)
    {
        bool negated = !chunk.IsEmpty && chunk[0] == '^';
        if (negated)
            chunk = chunk[1..];

        bool matched = false;
        do
        {
            int lower = ReadClassRune(ref chunk, allowEscape, originalPattern);
            int upper = lower;
            if (chunk[0] == '-')
            {
                chunk = chunk[1..];
                upper = ReadClassRune(ref chunk, allowEscape, originalPattern);
            }
            matched |= lower <= value && value <= upper;
        } while (chunk[0] != ']');

        chunk = chunk[1..];
        return matched != negated;
    }

    private static int ReadClassRune(ref ReadOnlySpan<byte> chunk, bool allowEscape, string originalPattern)
    {
        if (chunk.IsEmpty || chunk[0] is (byte)'-' or (byte)']')
            throw new BadPatternException(originalPattern);
        if (chunk[0] == '\\' && allowEscape)
            chunk = chunk[1..];
        if (Rune.DecodeFromUtf8(chunk, out Rune rune, out int length) != OperationStatus.Done || length == chunk.Length)
            throw new BadPatternException(originalPattern);

        chunk = chunk[length..];
        return rune.Value;
    }

    private static int ReadNameRune(ref ReadOnlySpan<byte> name)
    {
        OperationStatus status = Rune.DecodeFromUtf8(name, out Rune rune, out int length);
        name = name[(status == OperationStatus.Done ? length : 1)..];
        return status == OperationStatus.Done ? rune.Value : Rune.ReplacementChar.Value;
    }

    private sealed class BadPatternException(string pattern) : ArgumentException(null, nameof(pattern))
    {
        public override string Message { get; } = $"vfs: bad search pattern {GoText.Quote(pattern)}: syntax error in pattern";
    }
}
