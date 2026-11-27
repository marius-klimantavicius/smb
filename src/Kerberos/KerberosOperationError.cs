using System.Globalization;

namespace Smb.Kerberos;

public sealed class KerberosOperationError : Exception
{
    public const string EncodingError = "Encoding_Error";
    public const string NetworkingError = "Networking_Error";
    public const string DecryptingError = "Decrypting_Error";
    public const string EncryptingError = "Encrypting_Error";
    public const string ChecksumError = "Checksum_Error";
    public const string MessageError = "KRBMessage_Handling_Error";
    public const string ConfigurationError = "Configuration_Error";
    public const string KdcError = "KDC_Error";

    public string RootCause { get; }
    public IReadOnlyList<string> Messages { get; private set; }
    public override string Message => $"[Root cause: {RootCause}] {string.Join(" < ", Messages)}";

    public KerberosOperationError(string rootCause, string message)
        : this(rootCause, Array.AsReadOnly<string>([message])) { }

    private KerberosOperationError(string rootCause, IReadOnlyList<string> messages, Exception? inner = null)
        : base(null, inner)
    {
        RootCause = rootCause;
        Messages = messages;
    }

    public KerberosOperationError Add(string category, string message)
    {
        Messages = Array.AsReadOnly<string>([$"{category}: {message}", .. Messages]);
        return this;
    }

    public static KerberosOperationError Create(string category, string format, params object?[] arguments) => new KerberosOperationError(category, $"{category}: {FormatMessage(format, arguments)}");

    public static KerberosOperationError Wrap(Exception error, string category, string message)
        => error is KerberosOperationError operation
            ? new KerberosOperationError(operation.RootCause, operation.Messages, operation.InnerException)
                .Add(category, message)
            : new KerberosOperationError(category, Array.AsReadOnly<string>([$"{category}: {message}: {error.Message}"]), error);

    public static KerberosOperationError Wrap(Exception error, string category, string format, params object?[] arguments)
        => Wrap(error, category, FormatMessage(format, arguments));

    private static string FormatMessage(string format, object?[] arguments)
        => arguments.Length == 0 ? format : string.Format(CultureInfo.InvariantCulture, format, arguments);
}
