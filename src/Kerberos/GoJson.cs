using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Smb.Kerberos;

internal static class GoJson
{
    private static readonly KerberosJsonContext IndentedContext = new KerberosJsonContext(new JsonSerializerOptions { WriteIndented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    private static readonly Regex JsonEscapes = new Regex(@"\\\\|\\u([0-9a-fA-F]{4})|[<>&]", RegexOptions.CultureInvariant);
    private static readonly Comparer<byte[]> Utf8ByteOrder = Comparer<byte[]>.Create((left, right) => left.AsSpan().SequenceCompareTo(right));

    internal static IOrderedEnumerable<KeyValuePair<string, TValue>> OrderByKey<TValue>(IEnumerable<KeyValuePair<string, TValue>> entries) => entries.OrderBy(entry => Encoding.UTF8.GetBytes(entry.Key), Utf8ByteOrder);

    // encoding/json escapes HTML-sensitive text but writes other Unicode directly, including supplementary characters.
    internal static string SerializeIndented(JsonNode? value) => JsonEscapes.Replace(JsonSerializer.Serialize(value, IndentedContext.JsonNode), FormatJsonEscape);

    internal static JsonNode? Strings(IReadOnlyList<string>? values) => JsonSerializer.SerializeToNode(values, KerberosJsonContext.Default.IReadOnlyListString);

    internal static string FormatTime(DateTimeOffset time, GoCredentialTime? exact = null)
    {
        if (exact is not null)
            return FormatTime(exact);

        const string timestamp = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF";
        return time.ToString(time.Offset == TimeSpan.Zero ? timestamp + "'Z'" : timestamp + "zzz", CultureInfo.InvariantCulture);
    }

    private static string FormatTime(GoCredentialTime time)
    {
        var localSeconds = time.Seconds + time.OffsetSeconds;
        var offsetMinutes = time.OffsetSeconds / 60;
        if (localSeconds > DateTime.MaxValue.Ticks / TimeSpan.TicksPerSecond || Math.Abs(offsetMinutes) >= 24 * 60)
            throw new FormatException("Credential gob timestamp cannot be represented in Go JSON.");

        // Go supports year zero. Shift by a Gregorian cycle to format that date with DateTime.
        var local = localSeconds < 0 ? new DateTime(401, 1, 1).AddSeconds(localSeconds) : new DateTime(localSeconds * TimeSpan.TicksPerSecond);
        var timestamp = local.ToString(localSeconds < 0 ? "'0000'-MM-dd'T'HH:mm:ss" : "yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
        if (time.Nanosecond != 0)
            timestamp += "." + time.Nanosecond.ToString("D9", CultureInfo.InvariantCulture).TrimEnd('0');
        if (time.OffsetSeconds == 0)
            return timestamp + "Z";

        // Go prints the actual local clock and truncates only the RFC 3339 offset suffix.
        var minutes = Math.Abs(offsetMinutes);
        return FormattableString.Invariant($"{timestamp}{(offsetMinutes < 0 ? '-' : '+')}{minutes / 60:D2}:{minutes % 60:D2}");
    }

    private static string FormatJsonEscape(Match match)
    {
        if (match.Groups[1].Success)
        {
            var value = (char)int.Parse(match.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return value is <= '\u001f' or '"' or '\\' or '<' or '>' or '&' or '\u2028' or '\u2029' ? match.Value.ToLowerInvariant() : value.ToString();
        }

        return match.Value switch { "<" => @"\u003c", ">" => @"\u003e", "&" => @"\u0026", _ => match.Value };
    }
}
