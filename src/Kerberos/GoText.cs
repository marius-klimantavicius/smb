using System.Globalization;
using System.Text;

namespace Smb.Kerberos;

internal static class GoText
{
    internal static string Quote(string value)
    {
        // Go's %q leaves printable Unicode in place and escapes other runes.
        var quoted = new StringBuilder("\"");
        foreach (Rune rune in value.EnumerateRunes())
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
        return quoted.Append('"').ToString();
    }

    internal static bool IsPrintable(Rune rune) => rune.Value == ' ' ||
        Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator or UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned);
}
