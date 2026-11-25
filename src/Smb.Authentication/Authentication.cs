namespace Smb.Authentication;

public sealed record Identity(
    string Username,
    string Domain = "",
    string Sid = "",
    IReadOnlyList<string>? Groups = null);

public sealed record AcceptResult(
    byte[]? OutputToken = null,
    Identity? Identity = null,
    byte[]? SessionKey = null);

public interface IAuthenticator
{
    ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default);
}

public delegate IAuthenticator AuthenticatorFactory();

public interface ICredentialLookup
{
    ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(
        string domain,
        string user,
        CancellationToken cancellationToken = default);
}

public interface IAuthenticationInitiator
{
    string MechanismOid { get; }
    byte[]? SessionKey { get; }

    byte[] Negotiate();
    byte[] Authenticate(ReadOnlySpan<byte> challenge);
    void Complete(ReadOnlySpan<byte> finalToken);
    byte[]? ComputeMic(ReadOnlySpan<byte> message);
}

public class AuthenticationException : Exception
{
    public AuthenticationException(string message) : base(message) { }

    public AuthenticationException(string message, Exception innerException)
        : base(message, innerException) { }
}

public class InvalidNtlmMessageException(string message = "ntlmssp: invalid NTLM message")
    : AuthenticationException(message);

public sealed class NtlmShortMessageException() : InvalidNtlmMessageException("ntlmssp: short message");

public sealed class LogonFailedException : AuthenticationException
{
    public LogonFailedException() : base("auth: logon failed") { }
}

public static class GuestAuthentication
{
    public static AuthenticatorFactory CreateFactory() => static () => new GuestAuthenticator();

    private sealed class GuestAuthenticator : IAuthenticator
    {
        public ValueTask<AcceptResult> AcceptAsync(
            ReadOnlyMemory<byte> token,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(new AcceptResult(Identity: new Identity("guest")));
        }
    }
}
