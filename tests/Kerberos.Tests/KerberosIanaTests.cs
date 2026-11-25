using System.Globalization;
using System.Reflection;
using Smb.Kerberos;

internal static class KerberosIanaTests
{
    internal static void Run()
    {
        var registries = new Dictionary<string, Type>(StringComparer.Ordinal)
        {
            ["iana"] = typeof(KerberosIana),
            ["iana/addrtype"] = typeof(KerberosIana.AddressType),
            ["iana/adtype"] = typeof(KerberosIana.AuthorizationDataType),
            ["iana/asnAppTag"] = typeof(KerberosIana.ApplicationTag),
            ["iana/chksumtype"] = typeof(KerberosIana.ChecksumType),
            ["iana/errorcode"] = typeof(KerberosIana.ErrorCode),
            ["iana/etypeID"] = typeof(KerberosIana.EncryptionTypeId),
            ["iana/flags"] = typeof(KerberosIana.FlagIndex),
            ["iana/keyusage"] = typeof(KerberosIana.KeyUsage),
            ["iana/msgtype"] = typeof(KerberosIana.MessageType),
            ["iana/nametype"] = typeof(KerberosIana.NameType),
            ["iana/patype"] = typeof(KerberosIana.PreauthenticationType),
            ["iana/trtype"] = typeof(KerberosIana.TransitedType),
        };
        Equal("public registry types", registries.Count - 1, typeof(KerberosIana).GetNestedTypes(BindingFlags.Public).Length);
        var constants = registries.SelectMany(registry => registry.Value
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(field => field.IsLiteral)
            .Select(field => (Key: (registry.Key, field.Name), Value: field.GetRawConstantValue())))
            .ToDictionary(field => field.Key, field => field.Value);

        var additionalTicket = ("iana/flags", nameof(KerberosIana.FlagIndex.CNameInAdditionalTicket));
        constants.Remove(additionalTicket, out object? additionalTicketValue);
        Equal($"{additionalTicket}", 14, additionalTicketValue);

        IReadOnlyDictionary<string, int> names = KerberosIana.EncryptionTypeId.ByName;
        var remainingNames = new Dictionary<string, int>(names, StringComparer.Ordinal);
        var errorLookups = new List<(int Code, string Description)>();
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "iana-registry.txt")))
        {
            string[] fields = line.Split('\t');
            switch (fields[0])
            {
                case "const":
                    var key = (fields[1], fields[2]);
                    object expected = fields[3] switch
                    {
                        "int32" or "untyped int" => int.Parse(fields[4], CultureInfo.InvariantCulture),
                        "uint32" => uint.Parse(fields[4], CultureInfo.InvariantCulture),
                        _ => throw new InvalidOperationException($"Unexpected Go type {fields[3]} for {key}."),
                    };
                    constants.Remove(key, out object? actual);
                    Equal($"{key}", expected, actual);
                    break;
                case "etype":
                    string name = fields[1];
                    int? id = fields[2].Length == 0 ? null : int.Parse(fields[2], CultureInfo.InvariantCulture);
                    Equal($"encryption name entry '{name}'", id, remainingNames.Remove(name, out int entry) ? entry : null);
                    Equal($"encryption name lookup '{name}'", id, names.TryGetValue(name, out int match) ? match : null);
                    Equal($"supported encryption type '{name}'", int.Parse(fields[3], CultureInfo.InvariantCulture),
                        KerberosIana.EncryptionTypeId.GetSupportedType(name));
                    break;
                case "error":
                    errorLookups.Add((int.Parse(fields[1], CultureInfo.InvariantCulture), fields[2]));
                    break;
                default:
                    throw new InvalidOperationException($"Unknown IANA fixture row '{line}'.");
            }
        }

        Equal("unmapped managed constants", string.Empty, string.Join(", ", constants.Keys));
        Equal("unmapped encryption names", string.Empty, string.Join(", ", remainingNames.Keys));
        Throws<ArgumentNullException>(() => KerberosIana.EncryptionTypeId.GetSupportedType(null!));
        if (names is IDictionary<string, int> dictionary)
            Throws<NotSupportedException>(() => dictionary.Add("unknown-etype", 17));

        foreach ((int code, string description) in errorLookups)
            Equal($"error lookup {code}", description, KerberosIana.ErrorCode.Lookup(code));

        CultureInfo originalCulture = CultureInfo.CurrentCulture;
        var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
        culture.NumberFormat.NegativeSign = "minus ";
        try
        {
            CultureInfo.CurrentCulture = culture;
            foreach ((int code, string description) in errorLookups)
                Equal($"error lookup for {code} under custom culture", description, KerberosIana.ErrorCode.Lookup(code));
        }
        finally
        {
            CultureInfo.CurrentCulture = originalCulture;
        }
    }

    private static void Equal(string name, object? expected, object? actual)
    {
        if (!Equals(expected, actual))
            throw new InvalidOperationException($"IANA {name} expected '{expected ?? "<missing>"}', received '{actual ?? "<missing>"}'.");
    }

    private static void Throws<TException>(Action action) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new InvalidOperationException($"IANA check expected {typeof(TException).Name}.");
    }
}
