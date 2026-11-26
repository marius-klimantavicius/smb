using System.Buffers;
using System.Globalization;
using System.Text;

namespace Smb;

internal static class GoText
{
    internal static string Quote(string value)
    {
        // Go's %q leaves printable Unicode in place and escapes other runes.
        var quoted = new StringBuilder("\"");
        foreach (Rune rune in value.EnumerateRunes())
            AppendRune(quoted, rune);
        return quoted.Append('"').ToString();
    }

    internal static string Quote(ReadOnlySpan<byte> utf8)
    {
        var quoted = new StringBuilder("\"");
        while (!utf8.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(utf8, out var rune, out int length) == OperationStatus.Done)
            {
                AppendRune(quoted, rune);
                utf8 = utf8[length..];
            }
            else
            {
                quoted.Append(FormattableString.Invariant($"\\x{utf8[0]:x2}"));
                utf8 = utf8[1..];
            }
        }
        return quoted.Append('"').ToString();
    }

    private static void AppendRune(StringBuilder quoted, Rune rune)
    {
        quoted.Append(rune.Value switch
        {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\a' => "\\a",
            '\b' => "\\b",
            '\f' => "\\f",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\v' => "\\v",
            < ' ' or 0x7f => FormattableString.Invariant($"\\x{rune.Value:x2}"),
            _ when !IsPrintable(rune)
                => rune.IsBmp ? FormattableString.Invariant($"\\u{rune.Value:x4}")
                    : FormattableString.Invariant($"\\U{rune.Value:x8}"),
            _ => rune.ToString()
        });
    }

    internal static bool IsPrintable(Rune rune) => rune.Value == ' ' ||
        Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator or UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned);
}
