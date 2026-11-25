using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Smb.Kerberos;

internal static class GoJson
{
    private static readonly JsonSerializerOptions IndentedOptions = new()
    {
        WriteIndented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };
    private static readonly Regex JsonEscapes = new(@"\\\\|\\u([0-9a-fA-F]{4})|[<>&]", RegexOptions.CultureInvariant);

    // encoding/json escapes HTML-sensitive text but writes other Unicode directly, including supplementary characters.
    internal static string SerializeIndented<T>(T value)
        => JsonEscapes.Replace(JsonSerializer.Serialize(value, IndentedOptions), FormatJsonEscape);

    internal static string FormatTime(DateTimeOffset time)
    {
        const string timestamp = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF";
        return time.ToString(time.Offset == TimeSpan.Zero ? timestamp + "'Z'" : timestamp + "zzz", CultureInfo.InvariantCulture);
    }

    private static string FormatJsonEscape(Match match)
    {
        if (match.Groups[1].Success)
        {
            char value = (char)int.Parse(match.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return value is <= '\u001f' or '"' or '\\' or '<' or '>' or '&' or '\u2028' or '\u2029'
                ? match.Value.ToLowerInvariant()
                : value.ToString();
        }
        return match.Value switch
        {
            "<" => @"\u003c", ">" => @"\u003e", "&" => @"\u0026", _ => match.Value
        };
    }
}
