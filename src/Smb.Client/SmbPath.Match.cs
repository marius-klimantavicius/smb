// Copyright 2010 The Go Authors. All rights reserved.
// Portions Copyright 2021 Hiroshi Ioka. All rights reserved.
// See THIRD-PARTY-NOTICES.txt for the license.

using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace Smb.Client;

/// <summary>The shell pattern contains an invalid character class.</summary>
public sealed class SmbBadPatternException : ArgumentException
{
    public SmbBadPatternException() : base("syntax error in pattern") { }
}

public static partial class SmbPath
{
    /// <summary>Matches an entire name against a shell pattern with *, ?, and character classes.</summary>
    /// <remarks>The separator is a backslash. Wildcards * and ? do not match a separator.</remarks>
    /// <exception cref="SmbBadPatternException">Matching encounters a malformed class.</exception>
    public static bool Match(string pattern, string name) => MatchWithResult(pattern, name).GetMatchOrThrow();

    /// <summary>Matches an entire name against a shell pattern and returns the outcome and any syntax error.</summary>
    /// <remarks>Matching uses the same rules as <see cref="Match"/>, including pattern normalization.
    /// Matching checks syntax in each chunk it reaches, including after a mismatch within that chunk.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="pattern"/> or <paramref name="name"/> is null.</exception>
    public static SmbMatchResult MatchWithResult(string pattern, string name)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        ArgumentNullException.ThrowIfNull(name);
        var normalize = NormalizePaths;
        var text = normalize ? pattern.AsSpan(CurrentDirectoryPrefixLength(pattern)) : pattern;

        // A UTF-16 code unit needs at most three UTF-8 bytes, including a replacement character.
        const int stackChars = 128;
        var patternBytes = text.Length <= stackChars
            ? stackalloc byte[text.Length * 3] : new byte[Encoding.UTF8.GetByteCount(text)];
        var nameBytes = name.Length <= stackChars
            ? stackalloc byte[name.Length * 3] : new byte[Encoding.UTF8.GetByteCount(name)];
        patternBytes = patternBytes[..Encoding.UTF8.GetBytes(text, patternBytes)];
        if (normalize)
            patternBytes.Replace((byte)'/', (byte)PathSeparator);
        return MatchCore(patternBytes, nameBytes[..Encoding.UTF8.GetBytes(name, nameBytes)]);
    }

    /// <summary>Matches an entire byte sequence against a shell pattern with *, ?, and character classes.</summary>
    /// <remarks>
    /// Literals compare byte for byte. The ? wildcard and character classes decode UTF-8 from the name,
    /// consuming each malformed byte as U+FFFD. Wildcards * and ? stop at backslashes.
    /// When <see cref="NormalizePaths"/> is enabled, the pattern's ASCII forward slashes become backslashes
    /// and leading current-directory segments are removed. Both input buffers are read-only.
    /// </remarks>
    /// <exception cref="SmbBadPatternException">
    /// Matching encounters a malformed class, including invalid UTF-8 in the class.
    /// </exception>
    public static bool MatchBytes(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name) =>
        MatchBytesWithResult(pattern, name).GetMatchOrThrow();

    /// <summary>Matches an entire byte sequence against a shell pattern and returns the outcome and any syntax error.</summary>
    /// <remarks>Matching uses the same rules as <see cref="MatchBytes"/>, including pattern normalization.
    /// Matching checks syntax in each chunk it reaches, including after a mismatch within that chunk.</remarks>
    public static SmbMatchResult MatchBytesWithResult(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)
    {
        if (NormalizePaths)
        {
            // Both spellings normalize to a leading current-directory segment.
            while (pattern.Length >= 2 && pattern[0] == '.' && pattern[1] is (byte)'/' or (byte)PathSeparator)
                pattern = pattern[2..];

            if (pattern.Contains((byte)'/'))
            {
                var normalized = pattern.ToArray();
                normalized.AsSpan().Replace((byte)'/', (byte)PathSeparator);
                pattern = normalized;
            }
        }
        return MatchCore(pattern, name);
    }

    internal static bool HasMeta(string path) => path.AsSpan().ContainsAny('*', '?', '[');

    internal static string SimplifyPattern(string pattern) => CharacterRangePattern().Replace(pattern, "?");

    private static SmbMatchResult MatchCore(ReadOnlySpan<byte> remaining, ReadOnlySpan<byte> input)
    {
        // The reference scans bytes after a star and reads Unicode scalars for ? and classes.
        while (!remaining.IsEmpty)
        {
            (var star, var start, var end) = ScanChunk(remaining);
            var chunk = remaining[start..end];
            remaining = remaining[end..];
            if (star && chunk.IsEmpty)
                return new SmbMatchResult(!input.Contains((byte)PathSeparator), null);

            (var consumed, var error) = MatchChunk(chunk, input);
            if (error is not null)
                return new SmbMatchResult(false, error);
            if (consumed >= 0 && (!remaining.IsEmpty || consumed == input.Length))
            {
                input = input[consumed..];
                continue;
            }
            if (!star)
                return default;

            var matched = false;
            for (var i = 0; i < input.Length && !IsPathSeparatorByte(input[i]); i++)
            {
                var skip = i + 1;
                (consumed, error) = MatchChunk(chunk, input[skip..]);
                if (error is not null)
                    return new SmbMatchResult(false, error);
                if (consumed >= 0 && (!remaining.IsEmpty || skip + consumed == input.Length))
                {
                    input = input[(skip + consumed)..];
                    matched = true;
                    break;
                }
            }
            if (!matched)
                return default;
        }
        return new SmbMatchResult(input.IsEmpty, null);
    }

    private static (bool Star, int Start, int End) ScanChunk(ReadOnlySpan<byte> pattern)
    {
        var start = 0;
        while (start < pattern.Length && pattern[start] == '*')
            start++;

        var inClass = false;
        var end = start;
        for (; end < pattern.Length; end++)
        {
            switch (pattern[end])
            {
                case (byte)'[':
                    inClass = true;
                    break;
                case (byte)']':
                    inClass = false;
                    break;
                case (byte)'*' when !inClass:
                    return (start > 0, start, end);
            }
        }
        return (start > 0, start, end);
    }

    private static (int Consumed, SmbBadPatternException? Error) MatchChunk(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)
    {
        var position = 0;
        var failed = false;
        while (!pattern.IsEmpty)
        {
            failed |= position == name.Length;
            var token = pattern[0];
            pattern = pattern[1..];
            // Continue parsing the chunk after a mismatch to detect malformed classes.
            if (token == '[')
            {
                Rune rune = default;
                if (!failed)
                    rune = ReadNameRune(name, ref position);
                if (!TryMatchClass(ref pattern, rune.Value, out var matched))
                    return (-1, SmbErrors.BadPattern);
                failed |= !matched;
            }
            else if (!failed && token == '?')
            {
                failed = IsPathSeparatorByte(name[position]);
                ReadNameRune(name, ref position);
            }
            else if (!failed)
            {
                failed = token != name[position++];
            }
        }
        return (failed ? -1 : position, null);
    }

    private static bool TryMatchClass(ref ReadOnlySpan<byte> pattern, int value, out bool matched)
    {
        var negated = !pattern.IsEmpty && pattern[0] == '^';
        if (negated)
            pattern = pattern[1..];

        matched = false;
        do
        {
            if (!TryReadClassRune(ref pattern, out var low))
                return false;
            var high = low;
            if (pattern[0] == '-')
            {
                pattern = pattern[1..];
                if (!TryReadClassRune(ref pattern, out high))
                    return false;
            }
            matched |= low <= value && value <= high;
        } while (pattern[0] != ']');

        pattern = pattern[1..];
        matched = matched != negated;
        return true;
    }

    private static bool TryReadClassRune(ref ReadOnlySpan<byte> pattern, out int value)
    {
        value = default;
        if (pattern.IsEmpty || pattern[0] is (byte)'-' or (byte)']' ||
            Rune.DecodeFromUtf8(pattern, out var rune, out var length) != OperationStatus.Done ||
            length == pattern.Length)
            return false;
        pattern = pattern[length..];
        value = rune.Value;
        return true;
    }

    private static Rune ReadNameRune(ReadOnlySpan<byte> name, ref int position)
    {
        var status = Rune.DecodeFromUtf8(name[position..], out var rune, out var length);
        position += status == OperationStatus.Done ? length : 1;
        return status == OperationStatus.Done ? rune : Rune.ReplacementChar;
    }

    [GeneratedRegex(@"\[^?[^\[\]]+\]", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterRangePattern();
}
