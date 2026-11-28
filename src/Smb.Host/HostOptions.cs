namespace Smb.Host;

internal sealed class HostOptions
{
    private readonly Dictionary<string, string> _strings = new Dictionary<string, string>(StringComparer.Ordinal);
    private readonly Dictionary<string, bool> _booleans = new Dictionary<string, bool>(StringComparer.Ordinal);

    public string? GetValue(string name) => _strings.GetValueOrDefault(name);

    public bool IsEnabled(string name) => _booleans.GetValueOrDefault(name);

    public static HostOptions? Parse(ReadOnlySpan<string> args)
    {
        var options = new HostOptions();
        for (var index = 0; index < args.Length; index++)
        {
            var arg = args[index];
            if (arg.Length < 2 || arg[0] != '-' || arg == "--")
                break;

            var flag = arg[(arg[1] == '-' ? 2 : 1)..];
            if (flag[0] is '-' or '=')
                throw new ArgumentException($"bad flag syntax: {arg}");

            var equals = flag.IndexOf('=');
            var name = equals < 0 ? flag : flag[..equals];
            var value = equals < 0 ? null : flag[(equals + 1)..];
            switch (name)
            {
                case "help" or "h":
                    return null;

                case "require-encryption" or "require-signing" or "no-pac":
                    options._booleans[name] = value switch
                    {
                        null or "1" or "t" or "T" or "true" or "True" or "TRUE" => true,
                        "0" or "f" or "F" or "false" or "False" or "FALSE" => false,
                        _ => throw new ArgumentException($"invalid boolean value {GoText.Quote(value)} for -{name}: parse error"),
                    };
                    break;

                case "addr" or "dir" or "database" or "share" or "domain" or "server-name" or "user" or "users" or
                    "dialect" or "keytab" or "spn" or "docs" or "media" or "scratch":
                    if (value is null)
                    {
                        if (++index == args.Length)
                            throw new ArgumentException($"flag needs an argument: -{name}");

                        value = args[index];
                    }

                    options._strings[name] = value;
                    break;

                default:
                    throw new ArgumentException($"flag provided but not defined: -{name}");
            }
        }

        return options;
    }
}
