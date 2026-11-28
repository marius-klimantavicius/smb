using Smb.Kerberos;

internal static class KerberosTestFixtures
{
    internal static byte[] Hex(string name) => Convert.FromHexString(File.ReadAllText(
        Path.Combine(AppContext.BaseDirectory, "Reference", name + ".hex")).Trim());

    internal static CredentialCache Cache() => CredentialCache.Decode(Hex("ccache"));

    internal static void Bytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual)
        => Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));

    internal static void Fails(KerberosErrorCode expected, Action test)
        => Assert.Equal(expected, Assert.ThrowsAny<KerberosException>(test).Code);
}
