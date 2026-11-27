namespace Smb.Kerberos;

/// <summary>The password change server reported a nonzero status in an authenticated reply.</summary>
public sealed class KerberosPasswordChangeException : Exception
{
    /// <summary>The server's status and result message, including its original octets.</summary>
    public PasswordChangeResult Result { get; }

    internal KerberosPasswordChangeException(PasswordChangeResult result)
        : base($"Kerberos password change failed with status {(ushort)result.Status}. {result.Message}")
    {
        Result = result;
    }
}
