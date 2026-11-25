using System.Text;
using Smb.Kerberos;

internal static class ConfigurationInputTests
{
    internal static void Run()
    {
        string fixture = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-sections.conf"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        string path = Path.GetTempFileName();
        try
        {
            foreach (string ending in new[] { "\n", "\r\n", "\r" })
            {
                string lines = fixture.Replace("\n", ending, StringComparison.Ordinal);
                CheckInputs(lines, ending == "\r" ? "" : "CURRENT.TEST", ending == "\r" ? 0 : 1);
                CheckInputs("\uFEFF" + lines, "", ending == "\r" ? 0 : 1);
            }

            const string keytab = "/тест/realm\r🧪\uFEFF.keytab";
            const string comment = "# this comment covers the entire LF-delimited line\r[realms]\n";
            const string mixed = "\uFEFF[libdefaults]\r\ndefault_realm = IGNORED.TEST\n" +
                "[libdefaults]\r[plugins]\ndefault_realm = RÉALM.TEST\r\n" +
                "default_keytab_name = " + keytab + "\n" +
                "[realms]\r\nRÉALM.TEST = {\nkdc = kdc.test\r\n}\n" +
                "[realms]\r\n" + comment + "[plugins]\r\n" +
                "[domain_realm]\nhost.example.test = RÉALM.TEST\r";
            CheckInputs(mixed, "RÉALM.TEST", 1, keytab, "RÉALM.TEST");
            CheckInputs(mixed.Replace(comment, comment + "\r\n", StringComparison.Ordinal),
                "RÉALM.TEST", 0, keytab, "RÉALM.TEST");

            Encoding[] unicodeEncodings =
            [Encoding.Unicode, Encoding.BigEndianUnicode, Encoding.UTF32, new UTF32Encoding(bigEndian: true, byteOrderMark: true)];
            foreach (Encoding encoding in unicodeEncodings)
            {
                File.WriteAllText(path, "[libdefaults]\r\ndefault_realm = RÉALM.TEST\r\n", encoding);
                Check(KerberosConfiguration.Load(path, out var warning), warning, encoding.WebName, "RÉALM.TEST", 0);
            }
        }
        finally
        {
            File.Delete(path);
        }

        using var lineReader = new LineReader();
        Check(KerberosConfiguration.Parse(lineReader, out var lineWarning), lineWarning, "ReadLine-only reader", "LEGACY.TEST", 0);

        using var invalidReader = new InvalidReader();
        try
        {
            KerberosConfiguration.Parse(invalidReader);
            throw new InvalidOperationException("The invalid directive was accepted.");
        }
        catch (KerberosConfigurationException exception) when (exception.Kind == KerberosConfigurationError.Invalid)
        {
        }

        void CheckInputs(string input, string realm, int realmCount, string? keytab = null, string? mappedRealm = null)
        {
            Check(KerberosConfiguration.Parse(input, out var stringWarning), stringWarning, "string", realm, realmCount, keytab, mappedRealm);
            using var reader = new ChunkReader(input);
            Check(KerberosConfiguration.Parse(reader, out var readerWarning), readerWarning, "reader", realm, realmCount, keytab, mappedRealm);
            File.WriteAllText(path, input, utf8);
            Check(KerberosConfiguration.Load(path, out var fileWarning), fileWarning, "file", realm, realmCount, keytab, mappedRealm);
        }
    }

    private static void Check(KerberosConfiguration config, KerberosConfigurationException? warning, string input,
        string realm, int realmCount, string? keytab = null, string? mappedRealm = null)
    {
        if (warning is not null || config.Defaults.DefaultRealm != realm || config.Realms.Count != realmCount ||
            (keytab is not null && config.Defaults.DefaultKeytabName != keytab) ||
            (mappedRealm is not null && config.ResolveRealm("host.example.test") != mappedRealm))
            throw new InvalidOperationException($"Unexpected {input} configuration result.\n{config.ToJson()}");
    }

    private sealed class ChunkReader(string input) : TextReader
    {
        private int position;

        public override int Read(Span<char> buffer)
        {
            if (position == input.Length || buffer.IsEmpty)
                return 0;
            buffer[0] = input[position++];
            return 1;
        }
    }

    private sealed class LineReader : TextReader
    {
        private readonly Queue<string> lines = new(["[libdefaults]", "default_realm = LEGACY.TEST"]);

        public override string? ReadLine() => lines.TryDequeue(out string? line) ? line : null;
    }

    private sealed class InvalidReader : TextReader
    {
        private bool read;

        public override int Read(Span<char> buffer)
        {
            if (read)
                throw new InvalidOperationException("The parser read past the invalid directive.");
            read = true;
            const string input = "[libdefaults]\nnoaddresses = broken\n";
            input.AsSpan().CopyTo(buffer);
            return input.Length;
        }
    }
}
