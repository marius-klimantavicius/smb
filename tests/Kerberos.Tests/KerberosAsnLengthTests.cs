using System.Formats.Asn1;
using System.Globalization;
using Smb.Kerberos;

internal static class KerberosAsnLengthTests
{
    internal static void Run()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "asn1-lengths.txt");
        foreach (string line in File.ReadLines(path))
        {
            string[] fields = line.Split(' ');
            string input = fields[1];
            string expected = fields[2];
            switch (fields[0])
            {
                case "marshal":
                    long length = long.Parse(input, CultureInfo.InvariantCulture);
                    if (expected == "divide-by-zero")
                        Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes(length));
                    else
                        Equal(expected.ToUpperInvariant(), Convert.ToHexString(KerberosAsn.MarshalLengthBytes(length)));
                    break;
                case "read":
                    byte[] encoded = input == "-" ? [] : Convert.FromHexString(input);
                    if (expected == "truncated")
                        Throws<AsnContentException>(() => KerberosAsn.GetLengthFromAsn(encoded));
                    else
                        Equal(long.Parse(expected, CultureInfo.InvariantCulture), KerberosAsn.GetLengthFromAsn(encoded));
                    break;
                default:
                    throw new InvalidOperationException($"Unknown ASN.1 length fixture operation {fields[0]}.");
            }
        }

        byte[] highTag = KerberosAsn.AddApplicationTag([2, 1, 1], 31);
        Equal("7F1F03020101", Convert.ToHexString(highTag));
        Equal(31L, KerberosAsn.GetLengthFromAsn(highTag));
        Equal((3, 1), KerberosAsn.ReadLength(highTag));
        Throws<AsnContentException>(() => KerberosAsn.ReadLength([0x30, 0x84, 0x80, 0, 0, 0]));
        Throws<ArgumentOutOfRangeException>(() => KerberosAsn.EncodeLength(-1));
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected ASN.1 length result {expected}, received {actual}.");
    }

    private static void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name} from the ASN.1 length helper.");
    }
}
