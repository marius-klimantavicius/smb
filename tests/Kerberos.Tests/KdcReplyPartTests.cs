using System.Formats.Asn1;
using Smb.Kerberos;

public static class KdcReplyPartTests
{
    [Fact]
    public static void AcceptsBothApplicationTags()
    {
        var tag26 = KerberosTestFixtures.Hex("encrypted-reply-part");

        // The pinned Go marshaler changes only the outer tag of this fixture.
        byte[] tag25 = [0x79, .. tag26.AsSpan(1)];

        var decoded25 = KdcReplyPart.Decode(tag25);
        var decoded26 = KdcReplyPart.Decode(tag26);
        Equal(25, decoded25.ApplicationTag);
        Equal(26, decoded26.ApplicationTag);
        Equal(42u, decoded26.Nonce);
        EqualBytes(tag25, decoded25.Encode());
        EqualBytes(tag25, decoded26.Encode());
        EqualBytes(tag26, (decoded26 with { ApplicationTag = 26 }).Encode());
        EqualBytes(tag25, (decoded26 with { ApplicationTag = 25 }).Encode());

        byte[] invalidTag = [0x7b, .. tag26.AsSpan(1)];
        Equal(KerberosErrorCode.MessageType, Throws<KerberosException>(() => KdcReplyPart.Decode(invalidTag)).Code);
        byte[] invalidClass = [0xba, .. tag26.AsSpan(1)];
        Throws<AsnContentException>(() => KdcReplyPart.Decode(invalidClass));
        Throws<AsnContentException>(() => KdcReplyPart.Decode(tag26.AsMemory(0, tag26.Length - 1)));
    }

    private static void EqualBytes(byte[] expected, byte[] actual) => Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected {expected}, received {actual}.");
    }

    private static T Throws<T>(Action action)
        where T : Exception
    {
        try
        {
            action();
        }
        catch (T exception)
        {
            return exception;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
