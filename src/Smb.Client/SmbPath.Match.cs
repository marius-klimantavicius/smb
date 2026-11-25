// Copyright 2010 The Go Authors. All rights reserved.
// Portions Copyright 2021 Hiroshi Ioka. All rights reserved.
// See THIRD-PARTY-NOTICES.txt for the license.

using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace Smb.Client;

/// <summary>The shell pattern contains an invalid character class.</summary>
public sealed class SmbBadPatternException() : ArgumentException("syntax error in pattern");

public static partial class SmbPath
{
    /// <summary>Matches an entire name against a shell pattern with *, ?, and character classes.</summary>
    /// <remarks>The separator is a backslash. Wildcards * and ? do not match a separator.</remarks>
    /// <exception cref="SmbBadPatternException">The pattern is malformed.</exception>
    public static bool Match(string pattern, string name)
    {
        pattern = NormalizePattern(pattern);
        ArgumentNullException.ThrowIfNull(name);
        // The reference scans bytes after a star and reads Unicode scalars for ? and classes.
        ReadOnlySpan<byte> remaining = Encoding.UTF8.GetBytes(pattern);
        ReadOnlySpan<byte> input = Encoding.UTF8.GetBytes(name);

        while (!remaining.IsEmpty)
        {
            (bool star, int start, int end) = ScanChunk(remaining);
            ReadOnlySpan<byte> chunk = remaining[start..end];
            remaining = remaining[end..];
            if (star && chunk.IsEmpty)
                return !input.Contains((byte)PathSeparator);

            int consumed = MatchChunk(chunk, input);
            if (consumed >= 0 && (!remaining.IsEmpty || consumed == input.Length))
            {
                input = input[consumed..];
                continue;
            }
            if (!star)
                return false;

            bool matched = false;
            for (int skip = 1; skip <= input.Length && input[skip - 1] != PathSeparator; skip++)
            {
                consumed = MatchChunk(chunk, input[skip..]);
                if (consumed >= 0 && (!remaining.IsEmpty || skip + consumed == input.Length))
                {
                    input = input[(skip + consumed)..];
                    matched = true;
                    break;
                }
            }
            if (!matched)
                return false;
        }
        return input.IsEmpty;
    }

    internal static bool HasMeta(string path) => path.AsSpan().ContainsAny('*', '?', '[');

    internal static string SimplifyPattern(string pattern) => CharacterRangePattern().Replace(pattern, "?");

    private static (bool Star, int Start, int End) ScanChunk(ReadOnlySpan<byte> pattern)
    {
        int start = 0;
        while (start < pattern.Length && pattern[start] == '*')
            start++;

        bool inClass = false;
        int end = start;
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

    private static int MatchChunk(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)
    {
        int position = 0;
        bool failed = false;
        while (!pattern.IsEmpty)
        {
            failed |= position == name.Length;
            byte token = pattern[0];
            pattern = pattern[1..];
            // Continue parsing the chunk after a mismatch to detect malformed classes.
            if (token == '[')
            {
                Rune rune = default;
                if (!failed)
                    rune = ReadNameRune(name, ref position);
                failed |= !MatchClass(ref pattern, rune.Value);
            }
            else if (!failed && token == '?')
            {
                failed = name[position] == PathSeparator;
                ReadNameRune(name, ref position);
            }
            else if (!failed)
            {
                failed = token != name[position++];
            }
        }
        return failed ? -1 : position;
    }

    private static bool MatchClass(ref ReadOnlySpan<byte> pattern, int value)
    {
        bool negated = !pattern.IsEmpty && pattern[0] == '^';
        if (negated)
            pattern = pattern[1..];

        bool matched = false;
        do
        {
            int low = ReadClassRune(ref pattern);
            int high = low;
            if (pattern[0] == '-')
            {
                pattern = pattern[1..];
                high = ReadClassRune(ref pattern);
            }
            matched |= low <= value && value <= high;
        } while (pattern[0] != ']');

        pattern = pattern[1..];
        return matched != negated;
    }

    private static int ReadClassRune(ref ReadOnlySpan<byte> pattern)
    {
        if (pattern.IsEmpty || pattern[0] is (byte)'-' or (byte)']' ||
            Rune.DecodeFromUtf8(pattern, out Rune rune, out int length) != OperationStatus.Done ||
            length == pattern.Length)
            throw new SmbBadPatternException();
        pattern = pattern[length..];
        return rune.Value;
    }

    private static Rune ReadNameRune(ReadOnlySpan<byte> name, ref int position)
    {
        OperationStatus status = Rune.DecodeFromUtf8(name[position..], out Rune rune, out int length);
        position += status == OperationStatus.Done ? length : 1;
        return status == OperationStatus.Done ? rune : Rune.ReplacementChar;
    }

    [GeneratedRegex(@"\[^?[^\[\]]+\]", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterRangePattern();
}
