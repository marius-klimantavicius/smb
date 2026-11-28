using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Smb.Kerberos;

public static class ConfigurationInputTests
{
    private const string LegacyWarning = "v4 configurations are not supported";

    [Fact]
    public static void ParsesConfigurationInputs()
    {
        CheckKeyCasing();
        var fixture = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-sections.conf"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var path = Path.GetTempFileName();
        try
        {
            foreach (var ending in new[] { "\n", "\r\n", "\r" })
            {
                var lines = fixture.Replace("\n", ending, StringComparison.Ordinal);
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

            foreach (var ending in new[] { "\n", "\r\n" })
            {
                var boundary = "#" + new string('x', 65535 - ending.Length);
                CheckInputs(boundary + ending + fixture, "CURRENT.TEST", 1);
                CheckInputs(boundary + "x" + ending + fixture, "", 0);
            }
            var unicodeBoundary = "#" + string.Concat(Enumerable.Repeat("🧪", 16383)) + "é";
            CheckInputs(unicodeBoundary + "\n" + fixture, "CURRENT.TEST", 1);
            CheckInputs(unicodeBoundary + "x\n" + fixture, "", 0);
            var bomBoundary = "\uFEFF#" + new string('x', 65531);
            CheckInputs(bomBoundary + "\n" + fixture, "CURRENT.TEST", 1);
            CheckInputs(bomBoundary + "x\n" + fixture, "", 0);
            CheckInputs(fixture + "[realms]\nOPEN.TEST = {\nv4_realm = OLD.TEST\n" + unicodeBoundary + "x\n}\n",
                "CURRENT.TEST", 0);

            const string realmStart = "[realms]\nTEST = {\n";
            const string activeKdc = "kdc = active.test\n";
            CheckInputs(realmStart + "v4_realm = OLD.TEST\n" + activeKdc + "}\n", "", 1, legacyWarning: true, kdc: "active.test:88");
            CheckInputs(realmStart + "v4_REALM = OLD.TEST\n}\n", "", 1, legacyWarning: true);
            CheckInputs(realmStart + "V4_REALM = OLD.TEST\nV4_realm = OLD.TEST\nkdc = active.test # v4_realm\n}\n",
                "", 1, kdc: "active.test:88");
            CheckInputs(realmStart + "v4_instance_convert = {\nkdc = skipped.test\n}\n" + activeKdc + "}\n",
                "", 1, legacyWarning: true, kdc: "active.test:88");
            CheckInputs(realmStart + "ignored_v4_setting = ignored\n" + activeKdc + "}\n",
                "", 1, legacyWarning: true, kdc: "active.test:88");
            CheckInputs(realmStart + "kdc = v4_active.test\n}\n",
                "", 1, legacyWarning: true, kdc: "v4_active.test:88");
            CheckInputs(realmStart + "v4_realm = OLD.TEST\n", "", 0);
            CheckInputs(realmStart + "v4_realm = OLD.TEST\n}\n[realms]\nREPLACEMENT = {\n" + activeKdc + "}\n",
                "", 1, legacyWarning: true, kdc: "active.test:88");

            const string invalid = realmStart + "v4_realm = OLD.TEST\n}\n[libdefaults]\npreferred_preauth_types = 17, 16\n";
            Throws<KerberosConfigurationException>(() => KerberosConfiguration.Parse(invalid), IsInvalid);
            using var invalidText = new StringReader(invalid);
            Throws<KerberosConfigurationException>(() => KerberosConfiguration.Parse(invalidText), IsInvalid);
            File.WriteAllText(path, invalid, utf8);
            Throws<KerberosConfigurationException>(() => KerberosConfiguration.Load(path), IsInvalid);
            Throws<FileNotFoundException>(() => KerberosConfiguration.Load(path + ".missing"));
            VerifyInvalidInputs(path, utf8);

            Encoding[] unicodeEncodings =
            [Encoding.Unicode, Encoding.BigEndianUnicode, Encoding.UTF32, new UTF32Encoding(bigEndian: true, byteOrderMark: true)];
            foreach (var encoding in unicodeEncodings)
            {
                File.WriteAllText(path, unicodeBoundary + "\n[libdefaults]\r\ndefault_realm = RÉALM.TEST\r\n", encoding);
                Check(KerberosConfiguration.Load(path, out var warning), warning, encoding.WebName, "RÉALM.TEST", 0);
            }
        }
        finally
        {
            File.Delete(path);
        }

        using var lineReader = new LineReader();
        Check(KerberosConfiguration.Parse(lineReader, out var lineWarning), lineWarning, "ReadLine-only reader", "LEGACY.TEST", 0);
        using var failedLineReader = new LineReader(new IOException());
        Check(KerberosConfiguration.Parse(failedLineReader, out var failedLineWarning), failedLineWarning,
            "ReadLine-only reader with I/O failure", "LEGACY.TEST", 0);

        using var invalidReader = new InvalidReader();
        Throws<KerberosConfigurationException>(() => KerberosConfiguration.Parse(invalidReader), IsInvalid);

        CheckFailedRead("", "", 0);
        CheckFailedRead(fixture, "CURRENT.TEST", 1);
        CheckFailedRead("[libdefaults]\ndefault_realm = PARTIAL.TEST\r", "PARTIAL.TEST", 0);
        CheckFailedRead("[realms]\nTEST = {\nv4_realm = OLD.TEST\nkdc = active.test\n}", "", 1, legacyWarning: true);
        CheckFailedRead("[realms]\nTEST = {\nv4_realm = OLD.TEST", "", 0);
        using var invalidTail = new ChunkReader("[libdefaults]\nnoaddresses = brok", new IOException());
        Throws<KerberosConfigurationException>(() => KerberosConfiguration.Parse(invalidTail), IsInvalid);

        const string keytabSetting = "default_keytab_name = ";
        var finalKeytab = new string('x', 65535 - keytabSetting.Length);
        var finalInput = "[libdefaults]\n" + keytabSetting + finalKeytab;
        Check(KerberosConfiguration.Parse(finalInput, out var finalWarning), finalWarning, "final line at byte limit", "", 0, finalKeytab);
        CheckFailedRead(finalInput, "", 0, keytab: finalKeytab);
        using var fullBuffer = new ChunkReader(finalInput + "x", new InvalidOperationException("Read beyond the byte limit."));
        Check(KerberosConfiguration.Parse(fullBuffer, out var fullWarning), fullWarning, "full buffer", "", 0, "/etc/krb5.keytab");

        var failure = new FormatException("Reader failed.");
        using var programmingError = new ChunkReader(fixture, failure);
        Throws<FormatException>(() => KerberosConfiguration.Parse(programmingError), exception => ReferenceEquals(exception, failure));
        using var cancelled = new ChunkReader(fixture, new OperationCanceledException());
        Throws<OperationCanceledException>(() => KerberosConfiguration.Parse(cancelled));

        var customInput = "#" + new string('x', 65536) + "|[libdefaults]|default_realm = TOKENS.TEST|" +
            "[realms]|TOKENS.TEST = {|v4_realm = OLD.TEST|kdc = active.test|}";
        var tokens = customInput.Split('|');
        Check(KerberosConfiguration.ParseTokens(tokens, out var tokenWarning), tokenWarning, "custom scanner",
            "TOKENS.TEST", 1, legacyWarning: true, kdc: "active.test:88");
        if (KerberosConfiguration.ParseTokens(tokens).Defaults.DefaultRealm != "TOKENS.TEST")
            throw new InvalidOperationException("The custom scanner lost its configuration when discarding the warning.");
        Check(KerberosConfiguration.ParseTokens(["[libdefaults]\ndefault_realm = EMBEDDED.TEST"], out var unsplitWarning),
            unsplitWarning, "unsplit scanner token", "", 0);

        var scannerFailure = new OverflowException("Custom scanner failed.");
        Throws<OverflowException>(() => KerberosConfiguration.ParseTokens(FailingTokens()),
            exception => ReferenceEquals(exception, scannerFailure));

        IEnumerable<string> FailingTokens()
        {
            yield return "[libdefaults]";
            throw scannerFailure;
        }

        void CheckFailedRead(string input, string realm, int realmCount, bool legacyWarning = false, string? keytab = null)
        {
            using var reader = new ChunkReader(input, new IOException());
            Check(KerberosConfiguration.Parse(reader, out var warning), warning, "I/O failure", realm, realmCount, keytab,
                legacyWarning: legacyWarning);
        }

        void CheckInputs(string input, string realm, int realmCount, string? keytab = null, string? mappedRealm = null,
            bool legacyWarning = false, string? kdc = null)
        {
            Check(KerberosConfiguration.Parse(input, out var stringWarning), stringWarning, "string", realm, realmCount, keytab, mappedRealm, legacyWarning, kdc);
            using var reader = new ChunkReader(input);
            Check(KerberosConfiguration.Parse(reader, out var readerWarning), readerWarning, "reader", realm, realmCount, keytab, mappedRealm, legacyWarning, kdc);
            File.WriteAllText(path, input, utf8);
            Check(KerberosConfiguration.Load(path, out var fileWarning), fileWarning, "file", realm, realmCount, keytab, mappedRealm, legacyWarning, kdc);
        }
    }

    internal static void CheckKeyCasing()
    {
        var input = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-key-casing.conf"));
        var config = KerberosConfiguration.Parse(input, out var warning);
        var realm = config.Realms.Single();
        if (warning is not null || config.Defaults.DefaultRealm != "Kİ.Realm" || config.Defaults.KdcTimeSync != 2 ||
            realm.Name != "Kİ.Realm" || !realm.AdminServers.SequenceEqual(["Admin.EXAMPLE:749"]) ||
            !realm.Kdcs.SequenceEqual(["Kdc.EXAMPLE:88"]))
            throw new InvalidOperationException("Unicode directive casing changed the parsed configuration.");

        foreach (var (host, expected) in new (string, string)[]
        {
            ("istanbul.example", "Kİ.Realm"),
            ("istanbul.example.", "Kİ.Realm"),
            ("ISTANBUL.example", ""),
            ("İSTANBUL.example", ""),
            ("HOST.köln.example.", "Suffix.Realm"),
            ("host.KÖLN.example", ""),
            ("𐐨.example", "Deseret.Realm"),
            ("𐐀.example", ""),
            ("ǆ.ꭰ.𐓘.example", "Unicode15.Realm"),
            ("ǅ.Ꭰ.𐒰.example", ""),
            ("\uA7CB.\U00010D50.example", "Unicode16.Realm"),
            ("\u0264.\U00010D70.example", ""),
            ("οσ.example", "Sigma.Realm"),
            ("ος.example", ""),
        })
        {
            if (config.ResolveRealm(host) != expected)
                throw new InvalidOperationException($"Unexpected realm resolution for {host}.");
        }

        using var json = JsonDocument.Parse(config.ToJson());
        var jsonRealm = json.RootElement.GetProperty("Realms")[0];
        var mappings = json.RootElement.GetProperty("DomainRealm");
        if (json.RootElement.GetProperty("LibDefaults").GetProperty("KDCTimeSync").GetInt32() != 2 ||
            jsonRealm.GetProperty("AdminServer")[0].GetString() != "Admin.EXAMPLE:749" ||
            jsonRealm.GetProperty("KDC")[0].GetString() != "Kdc.EXAMPLE:88" ||
            mappings.EnumerateObject().Count() != 6 ||
            mappings.GetProperty("istanbul.example").GetString() != "Kİ.Realm" ||
            mappings.GetProperty(".köln.example").GetString() != "Suffix.Realm" ||
            mappings.GetProperty("𐐨.example").GetString() != "Deseret.Realm" ||
            mappings.GetProperty("ǆ.ꭰ.𐓘.example").GetString() != "Unicode15.Realm" ||
            mappings.GetProperty("\uA7CB.\U00010D50.example").GetString() != "Unicode16.Realm" ||
            mappings.GetProperty("οσ.example").GetString() != "Sigma.Realm")
            throw new InvalidOperationException("Configuration JSON lost the normalized keys or original values.");

        CheckUnicodeLowercase();
    }

    private static void VerifyInvalidInputs(string path, Encoding encoding)
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-errors.txt");
        foreach (var row in File.ReadLines(fixture))
        {
            using var json = JsonDocument.Parse(row);
            var name = json.RootElement[0].GetString()!;
            var input = json.RootElement[1].GetString()!;
            var expected = json.RootElement[2].GetString()!;
            if (name == "factory")
            {
                var previousCulture = CultureInfo.CurrentCulture;
                try
                {
                    CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
                    var formatted = KerberosConfigurationException.CreateInvalid("{0}: {1:F2}", "é", 1.25);
                    var literal = KerberosConfigurationException.CreateInvalid("literal {braces}");
                    if (!IsInvalid(formatted) || formatted.Message != expected || formatted.InnerException is not null ||
                        !IsInvalid(literal) || literal.Message != "invalid krb5 config literal {braces}")
                        throw new InvalidOperationException("The invalid configuration factory did not preserve invariant formatting.");
                }
                finally
                {
                    CultureInfo.CurrentCulture = previousCulture;
                }
                continue;
            }

            var expectedCause = name switch
            {
                "libdefaults-line" or "adjacent-header-precedence" or "incomplete-realm-before-domain" or "domain-line" => null,
                "duration-day-overflow" or "duration-nanoseconds-overflow" => typeof(OverflowException),
                _ when name.StartsWith("realm-", StringComparison.Ordinal) && name != "realm-try-domains" => null,
                _ => typeof(FormatException),
            };
            using var reader = new StringReader(input);
            File.WriteAllText(path, input, encoding);
            // These scanner tokens use the same boundaries as the Go default scanner.
            var tokens = input.TrimEnd('\n').Split('\n').Select(line => line.EndsWith('\r') ? line[..^1] : line).ToArray();
            Check("string", () => KerberosConfiguration.Parse(input, out _));
            Check("reader", () => KerberosConfiguration.Parse(reader, out _));
            Check("file", () => KerberosConfiguration.Load(path, out _));
            Check("tokens", () => KerberosConfiguration.ParseTokens(tokens, out _));

            void Check(string parser, Action parse)
            {
                try { parse(); }
                catch (KerberosConfigurationException exception)
                {
                    if (!IsInvalid(exception) || exception.Message != expected || exception.InnerException?.GetType() != expectedCause)
                        throw new InvalidOperationException($"Unexpected {parser} diagnostic for {name}. Expected: {expected}", exception);
                    return;
                }
                throw new InvalidOperationException($"The {parser} parser accepted invalid configuration in {name}.");
            }
        }

        Throws<FormatException>(() => KerberosConfiguration.ParseDuration("1:2:3:4"),
            exception => exception.GetType() == typeof(FormatException));
        Throws<OverflowException>(() => KerberosConfiguration.ParseDuration("4294967296d"));
        Throws<OverflowException>(() => KerberosConfiguration.ParseDuration("9223372036854775808ns"));
    }

    private static void CheckUnicodeLowercase()
    {
        // In scalar order, BMP characters occupy one UTF-16 code unit and supplementary characters two.
        var scalars = new StringBuilder(0xF800 + 2 * 0x100000);
        Span<char> encoded = stackalloc char[2];
        for (var codePoint = 0; codePoint <= 0x10FFFF; codePoint++)
        {
            if (Rune.TryCreate(codePoint, out var scalar))
                scalars.Append(encoded[..scalar.EncodeToUtf16(encoded)]);
        }

        var actual = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(GoLowercase.ToLower(scalars.ToString()))));
        var expected = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-key-lowercase.txt")).Trim();
        if (actual != expected)
            throw new InvalidOperationException($"Go 1.22.2 lowercase digest differs: expected {expected}, received {actual}.");
    }

    private static void Check(KerberosConfiguration config, KerberosConfigurationException? warning, string input,
        string realm, int realmCount, string? keytab = null, string? mappedRealm = null, bool legacyWarning = false, string? kdc = null)
    {
        var warningMatches = legacyWarning
            ? warning is { Kind: KerberosConfigurationError.UnsupportedDirective, Message: LegacyWarning }
            : warning is null;
        if (!warningMatches || config.Defaults.DefaultRealm != realm || config.Realms.Count != realmCount ||
            (keytab is not null && config.Defaults.DefaultKeytabName != keytab) ||
            (mappedRealm is not null && config.ResolveRealm("host.example.test") != mappedRealm) ||
            (kdc is not null && !config.Realms.Single().Kdcs.SequenceEqual([kdc])))
            throw new InvalidOperationException($"Unexpected {input} configuration with default realm '{config.Defaults.DefaultRealm}', " +
                $"{config.Realms.Count} configured realms and warning '{warning?.Message}'.");
    }

    private static bool IsInvalid(KerberosConfigurationException exception) => exception.Kind == KerberosConfigurationError.Invalid;

    private static void Throws<T>(Action parse, Func<T, bool>? matches = null) where T : Exception
    {
        try { parse(); }
        catch (T exception) when (matches is null || matches(exception)) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private sealed class ChunkReader : TextReader
    {
        private readonly string _input;
        private readonly Exception? _failure;

        private int _position;

        public ChunkReader(string input, Exception? failure = null)
        {
            _input = input;
            _failure = failure;
        }

        public override int Read(Span<char> buffer)
        {
            if (_position == _input.Length && _failure is not null)
                throw _failure;
            if (_position == _input.Length || buffer.IsEmpty)
                return 0;
            buffer[0] = _input[_position++];
            return 1;
        }
    }

    private sealed class LineReader : TextReader
    {
        private readonly Exception? _failure;

        private readonly Queue<string> _lines = new Queue<string>(["[libdefaults]", "default_realm = LEGACY.TEST"]);

        public LineReader(Exception? failure = null)
        {
            _failure = failure;
        }

        public override string? ReadLine() => _lines.TryDequeue(out var line) ? line : _failure is null ? null : throw _failure;
    }

    private sealed class InvalidReader : TextReader
    {
        private bool _read;

        public override int Read(Span<char> buffer)
        {
            if (_read)
                throw new InvalidOperationException("The parser read past the invalid directive.");
            _read = true;
            const string input = "[libdefaults]\nnoaddresses = broken\n";
            input.AsSpan().CopyTo(buffer);
            return input.Length;
        }
    }
}
