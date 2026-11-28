using System.Formats.Asn1;
using System.Globalization;
using Smb.Kerberos;

public static class KerberosAsnLengthTests
{
    [Fact]
    public static void MatchesGoLengthFixtures()
    {
        var is32Bit = IntPtr.Size == sizeof(int);
        var fixture = is32Bit ? "asn1-lengths-32.txt" : "asn1-lengths.txt";
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", fixture);
        var cases = File.ReadAllLines(path);
        foreach (var line in cases)
        {
            var fields = line.Split(' ');
            var input = fields[1];
            var expected = fields[2];
            switch (fields[0])
            {
                case "marshal":
                    var length = long.Parse(input, CultureInfo.InvariantCulture);
                    if (expected == "divide-by-zero")
                        Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes(length));
                    else
                        Equal(expected.ToUpperInvariant(), Convert.ToHexString(KerberosAsn.MarshalLengthBytes(length)));

                    break;

                case "read":
                    var encoded = input == "-" ? [] : Convert.FromHexString(input);
                    if (expected == "truncated")
                        Throws<AsnContentException>(() => KerberosAsn.GetLengthFromAsn(encoded));
                    else
                        Equal(long.Parse(expected, CultureInfo.InvariantCulture), KerberosAsn.GetLengthFromAsn(encoded));

                    break;

                default:
                    throw new InvalidOperationException($"Unknown ASN.1 length fixture operation {fields[0]}.");
            }
        }

        if (is32Bit)
        {
            Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes((long)int.MinValue - 1));
            Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes((long)int.MaxValue + 1));
        }

        var highTag = KerberosAsn.AddApplicationTag([2, 1, 1], 31);
        Equal("7F1F03020101", Convert.ToHexString(highTag));
        Equal(31L, KerberosAsn.GetLengthFromAsn(highTag));
        Equal((3, 1), KerberosAsn.ReadLength(highTag));
        Throws<AsnContentException>(() => KerberosAsn.ReadLength([0x30, 0x84, 0x80, 0, 0, 0]));
        Throws<ArgumentOutOfRangeException>(() => KerberosAsn.EncodeLength(-1));
        Equal("8401000000", Convert.ToHexString(KerberosAsn.EncodeLength(1 << 24)));
        Equal((1 << 24, 5), KerberosAsn.ReadLength([0x30, 0x84, 1, 0, 0, 0]));
        Console.WriteLine($"Kerberos ASN.1 length checks passed ({8 * IntPtr.Size}-bit process, {cases.Length} Go oracle cases).");
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected ASN.1 length result {expected}, received {actual}.");
    }

    private static void Throws<T>(Action action)
        where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name} from the ASN.1 length helper.");
    }
}
