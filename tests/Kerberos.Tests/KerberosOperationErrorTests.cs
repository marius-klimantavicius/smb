using System.Globalization;
using Smb.Kerberos;

public static class KerberosOperationErrorTests
{
    [Fact]
    public static void MatchesPinnedOperationErrors()
    {
        var fixture = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "operation-errors.txt"))
            .Select(line => line.Split('\t', 2)).ToDictionary(row => row[0], row => row[1]);

        void CheckMessage(string name, Exception error)
        {
            var expected = fixture[name];
            if (error.Message != expected)
                throw new InvalidOperationException($"Operation error {name} expected '{expected}', received '{error.Message}'.");
        }

        var original = new KerberosOperationError(KerberosOperationError.EncodingError, "invalid value");
        CheckMessage("new", original);
        var initialMessages = original.Messages;
        var added = original.Add(KerberosOperationError.MessageError, "read failed");
        CheckMessage("original-after-add", original);
        Check(ReferenceEquals(added, original) && original.InnerException is null);
        Check(initialMessages.SequenceEqual(["invalid value"]));
        Check(original.Messages.SequenceEqual(["KRBMessage_Handling_Error: read failed", "invalid value"]));

        var wrapped = KerberosOperationError.Wrap(original, KerberosOperationError.ConfigurationError,
            "retry {0:00} ({1})", 7, "read");
        CheckMessage("wrap", wrapped);
        CheckMessage("original-after-wrap", original);
        Check(!ReferenceEquals(wrapped, original) && wrapped.InnerException is null);
        Check(wrapped.RootCause == KerberosOperationError.EncodingError);
        Check(wrapped.Messages.SequenceEqual(["Configuration_Error: retry 07 (read)", .. original.Messages]));

        var wrappedAgain = KerberosOperationError.Wrap(wrapped, KerberosOperationError.KdcError, "request failed");
        CheckMessage("wrap-again", wrappedAgain);
        wrapped.Add(KerberosOperationError.DecryptingError, "decrypt failed");
        CheckMessage("wrapped-after-add", wrapped);
        CheckMessage("wrapped-again-after-edit", wrappedAgain);
        original.Add(KerberosOperationError.ChecksumError, "checksum failed");
        CheckMessage("original-after-second-add", original);
        CheckMessage("wrapped-after-original-edit", wrapped);

        CheckMessage("create-literal", KerberosOperationError.Create(KerberosOperationError.EncryptingError, "value {0}"));
        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
            CheckMessage("create-formatted", KerberosOperationError.Create(KerberosOperationError.EncryptingError, "value {0:F2}", 1.25));
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }

        var underlying = new InvalidOperationException("timed out {retry}");
        var literal = KerberosOperationError.Wrap(underlying, KerberosOperationError.NetworkingError, "contact {0}");
        CheckMessage("wrap-literal", literal);
        Check(ReferenceEquals(literal.InnerException, underlying));
        var external = KerberosOperationError.Wrap(underlying, KerberosOperationError.NetworkingError, "contact {0}:{1}", "kdc", 88);
        CheckMessage("wrap-external", external);
        Check(ReferenceEquals(external.InnerException, underlying));
        var externalAgain = KerberosOperationError.Wrap(external, KerberosOperationError.KdcError, "request failed");
        CheckMessage("wrap-external-again", externalAgain);
        Check(ReferenceEquals(externalAgain.InnerException, underlying));
        Check(ReferenceEquals(externalAgain.Add(KerberosOperationError.MessageError, "read failed"), externalAgain));
        CheckMessage("wrap-external-again-after-add", externalAgain);
        CheckMessage("external-after-edits", external);
        Check(ReferenceEquals(externalAgain.InnerException, underlying));
    }

    private static void Check(bool condition, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Operation error check failed: {assertion}");
    }
}
