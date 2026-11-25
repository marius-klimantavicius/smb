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

    public KerberosOperationError(string rootCause, string message)
        : this(rootCause, [message]) { }

    private KerberosOperationError(string rootCause, IReadOnlyList<string> messages, Exception? inner = null)
        : base($"[Root cause: {rootCause}] {string.Join(" < ", messages)}", inner)
    {
        RootCause = rootCause;
        Messages = messages;
    }

    public string RootCause { get; }
    public IReadOnlyList<string> Messages { get; }

    public KerberosOperationError Add(string category, string message)
        => new(RootCause, Array.AsReadOnly(new[] { $"{category}: {message}" }.Concat(Messages).ToArray()), this);

    public static KerberosOperationError Create(string category, string format, params object?[] arguments)
    {
        string message = arguments.Length == 0 ? format : string.Format(CultureInfo.InvariantCulture, format, arguments);
        return new(category, $"{category}: {message}");
    }

    public static KerberosOperationError Wrap(Exception error, string category, string message)
        => error is KerberosOperationError operation
            ? operation.Add(category, message)
            : new(category, [$"{category}: {message}: {error.Message}"], error);
}
