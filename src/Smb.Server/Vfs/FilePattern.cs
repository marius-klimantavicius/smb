using System.Buffers;
using System.Text;

namespace Smb.Server.Vfs;

internal static class FilePattern
{
    public static Predicate<string> Compile(string pattern)
    {
        var tokens = ReadTokens(pattern);
        return name => Matches(tokens, name);
    }

    private static bool Matches(List<Token> tokens, string name)
    {
        // Apply the glob to whole Unicode scalars, as filepath.Match does for '?' and ranges.
        var previous = new bool[tokens.Count + 1];
        var current = new bool[previous.Length];
        previous[0] = true;
        for (int i = 0; i < tokens.Count && tokens[i].Kind == '*'; i++)
            previous[i + 1] = true;

        foreach (Rune rune in name.EnumerateRunes())
        {
            current[0] = false;
            for (int i = 0; i < tokens.Count; i++)
            {
                Token token = tokens[i];
                current[i + 1] = token.Kind == '*'
                    ? current[i] || previous[i + 1]
                    : previous[i] && token.Matches(rune);
            }
            (previous, current) = (current, previous);
        }
        return previous[^1];
    }

    private static List<Token> ReadTokens(string pattern)
    {
        var tokens = new List<Token>();
        int index = 0;
        while (index < pattern.Length)
        {
            char current = pattern[index];
            if (current is '*' or '?')
            {
                tokens.Add(new Token(current));
                index++;
            }
            else if (current == '[')
            {
                index++;
                bool negate = index < pattern.Length && pattern[index] == '^';
                if (negate)
                    index++;
                var ranges = new List<(Rune Lower, Rune Upper)>();
                while (true)
                {
                    Rune lower = ReadRune(pattern, ref index, inRange: true);
                    Rune upper = lower;
                    if (index < pattern.Length && pattern[index] == '-')
                    {
                        index++;
                        upper = ReadRune(pattern, ref index, inRange: true);
                    }
                    ranges.Add((lower, upper));
                    if (index == pattern.Length)
                        throw BadPattern(pattern);
                    if (pattern[index] == ']')
                        break;
                }
                index++;
                tokens.Add(new Token('[', Negate: negate, Ranges: ranges));
            }
            else
            {
                tokens.Add(new Token('l', ReadRune(pattern, ref index, inRange: false)));
            }
        }
        return tokens;
    }

    private static Rune ReadRune(string pattern, ref int index, bool inRange)
    {
        if (index == pattern.Length || (inRange && pattern[index] is '-' or ']'))
            throw BadPattern(pattern);
        if (pattern[index] == '\\' && !OperatingSystem.IsWindows())
            index++;
        if (Rune.DecodeFromUtf16(pattern.AsSpan(index), out Rune rune, out int count) != OperationStatus.Done)
            throw BadPattern(pattern);
        index += count;
        return rune;
    }

    private static ArgumentException BadPattern(string pattern) =>
        new($"vfs: bad search pattern \"{pattern}\": syntax error in pattern", nameof(pattern));

    private sealed record Token(char Kind, Rune Value = default, bool Negate = false, List<(Rune Lower, Rune Upper)>? Ranges = null)
    {
        public bool Matches(Rune rune) => Kind switch
        {
            '?' => true,
            '[' => Negate != Ranges!.Any(range => range.Lower <= rune && rune <= range.Upper),
            _ => Value == rune
        };
    }
}
