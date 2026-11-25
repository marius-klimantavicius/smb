using System.Globalization;

namespace Smb.Kerberos;

internal static class KerberosLog
{
    internal static void Write(Action<string>? logger, string format, object?[] arguments)
    {
        if (logger is null)
            return;

        string message = arguments.Length == 0 ? format : string.Format(CultureInfo.InvariantCulture, format, arguments);
        logger(message.EndsWith('\n') ? message : message + "\n");
    }
}
