using System.Formats.Asn1;
using System.Globalization;
using Smb.Kerberos;

public static class GssHelperTests
{
    [Fact]
    public static void MatchesGssHelperFixtures()
    {
        GssOidName[] names =
        [
            new GssOidName(GssOidName.OIDKRB5), new GssOidName(GssOidName.OIDMSLegacyKRB5), new GssOidName(GssOidName.OIDSPNEGO), new GssOidName(GssOidName.OIDGSSIAKerb),
            default, new GssOidName("krb5"), new GssOidName("MSLEGACYKRB5"), new GssOidName("GSSIAKERB"), new GssOidName(" KRB5"), new GssOidName("SPNEGO "),
            new GssOidName("1.2.840.113554.1.2.2"), new GssOidName("unknown"),
        ];
        if (default(GssOidName) != new GssOidName(string.Empty) || new GssOidName(null).ToOid() != string.Empty)
            throw new InvalidOperationException("Empty GSS mechanism names must have the default value.");

        var actual = new List<string>();
        foreach (var name in names)
        {
            var oid = name.ToOid();
            ArgumentNullException.ThrowIfNull(oid);
            actual.Add($"oid\t\"{name.Value}\"\t\"{oid}\"");
        }

        CheckLegacyFlags(actual);
        GssContextFlags[] masks =
        [
            GssContextFlags.Delegation, GssContextFlags.Mutual, GssContextFlags.Replay,
            GssContextFlags.Sequence, GssContextFlags.Confidentiality, GssContextFlags.Integrity, GssContextFlags.Anonymous,
        ];
        actual.Add("masks\t" + string.Join(',', masks.Select(mask => ((uint)mask).ToString(CultureInfo.InvariantCulture))));

        var expected = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "gss-helpers.txt"));
        if (expected.Length != actual.Count)
            throw new InvalidOperationException($"GSS helper fixture contains {expected.Length} rows, expected {actual.Count}.");
        for (var index = 0; index < expected.Length; index++)
        {
            if (expected[index] != actual[index])
                throw new InvalidOperationException($"Expected GSS helper row '{expected[index]}', received '{actual[index]}'.");
        }
    }

#pragma warning disable CS0618 // Exercise the intentionally obsolete public API.
    private static void CheckLegacyFlags(List<string> output)
    {
        output.Add(DescribeFlags("zero", default));
        var flags = GssLegacyContextFlags.Create();
        var separate = GssLegacyContextFlags.Create();
        output.Add(DescribeFlags("created", flags));
        var copy = flags;
        copy.Bytes![0] = 0x80;
        copy.BitLength = 31;
        output.Add(DescribeFlags("copy", copy));
        output.Add(DescribeFlags("original", flags));
        copy.Bytes = [0xA0, 0x80];
        copy.BitLength = 9;
        output.Add(DescribeFlags("replaced", copy));
        output.Add(DescribeFlags("separate", separate));
    }

    private static string DescribeFlags(string label, GssLegacyContextFlags flags)
    {
        var data = flags.Bytes is null ? "nil" : Convert.ToHexString(flags.Bytes);
        ReadOnlySpan<byte> bytes = flags.Bytes;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteBitString(bytes, bytes.Length * 8 - flags.BitLength);
        return FormattableString.Invariant($"flags\t{label}\t{flags.BitLength}\t{data}\t{Convert.ToHexString(writer.Encode())}");
    }
#pragma warning restore CS0618
}
