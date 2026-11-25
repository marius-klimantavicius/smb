using Smb.Kerberos;

internal static class KeytabSelectionTests
{
    internal static void Run()
    {
        const string service = "HTTP/node";
        const string realm = "TEST.GOKRB5";
        const string password = "synthetic-keytab-password";
        const EncryptionType type = EncryptionType.Aes128CtsHmacSha1;
        PrincipalName principal = new(PrincipalNameType.ServiceInstance, service);
        var keytab = new Keytab();
        DateTimeOffset zero = DateTimeOffset.MinValue;
        TimeSpan offset = TimeSpan.FromHours(2);
        keytab.AddEntry(service, realm, password, zero, 1, type);
        keytab.AddEntry(service, realm, password, zero.ToOffset(offset), 7, type);

        AssertNoKey(() => keytab.GetEncryptionKey(principal, realm, 1, type),
            "matching key not found in keytab. Looking for \"HTTP/node\" realm: TEST.GOKRB5 kvno: 1 etype: 17");
        AssertNoKey(() => keytab.GetEncryptionKey(principal, realm, 7, type),
            "matching key not found in keytab. Looking for \"HTTP/node\" realm: TEST.GOKRB5 kvno: 7 etype: 17");
        AssertNoKey(() => keytab.GetEncryptionKey(principal, realm, 0, type),
            "matching key not found in keytab. Looking for \"HTTP/node\" realm: TEST.GOKRB5 kvno: 0 etype: 17");

        DateTimeOffset first = zero.AddSeconds(1);
        keytab.AddEntry(service, realm, password, first, 2, type);
        keytab.AddEntry(service, realm, password, first.ToOffset(offset), 3, type);
        AssertVersion(2, keytab.GetEncryptionKey(principal, realm, 0, type).KeyVersion);
        AssertVersion(2, keytab.GetEncryptionKey(principal, realm, 2, type).KeyVersion);
        AssertVersion(3, keytab.GetEncryptionKey(principal, realm, 3, type).KeyVersion);

        DateTimeOffset newer = first.AddSeconds(1);
        keytab.AddEntry(service, realm, password, newer, 1, type);
        keytab.AddEntry(service, realm, password, first, 9, type);
        keytab.AddEntry(service, "test.gokrb5", password, newer.AddSeconds(1), 4, type);
        keytab.AddEntry("HTTP/Node", realm, password, newer.AddSeconds(1), 5, type);
        keytab.AddEntry("HTTP", realm, password, newer.AddSeconds(1), 6, type);
        keytab.AddEntry(service, realm, password, newer.AddSeconds(1), 8, EncryptionType.Aes256CtsHmacSha1);
        AssertVersion(1, keytab.GetEncryptionKey(principal, realm, 0, type).KeyVersion);
        AssertVersion(2, keytab.GetEncryptionKey(principal, realm, 2, type).KeyVersion);

        PrincipalName missing = new(PrincipalNameType.Principal, "HTTP/É😀\"\\\n\u001f\u00a0");
        AssertNoKey(() => keytab.GetEncryptionKey(missing, realm, 0, type),
            """matching key not found in keytab. Looking for "HTTP/É😀\"\\\n\x1f\u00a0" realm: TEST.GOKRB5 kvno: 0 etype: 17""");
    }

    private static void AssertVersion(uint expected, uint actual)
    {
        if (actual != expected)
            throw new InvalidOperationException($"Expected key version {expected}, received {actual}.");
    }

    private static void AssertNoKey(Action lookup, string expectedMessage)
    {
        try { lookup(); }
        catch (KerberosException exception) when (exception.Code == KerberosErrorCode.NoKey)
        {
            if (exception.Message != expectedMessage)
                throw new InvalidOperationException($"Expected keytab lookup error '{expectedMessage}'.");
            return;
        }
        throw new InvalidOperationException("Expected keytab lookup to fail with NoKey.");
    }
}
