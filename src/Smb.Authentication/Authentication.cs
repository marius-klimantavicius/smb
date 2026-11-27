namespace Smb.Authentication;

public delegate IAuthenticator AuthenticatorFactory();

public sealed record Identity
{
    public string Username { get; init; }
    public string Domain { get; init; }
    public string Sid { get; init; }
    public IReadOnlyList<string>? Groups { get; init; }

    public Identity(string Username, string Domain = "", string Sid = "", IReadOnlyList<string>? Groups = null)
    {
        this.Username = Username;
        this.Domain = Domain;
        this.Sid = Sid;
        this.Groups = Groups;
    }

    public void Deconstruct(out string Username, out string Domain, out string Sid, out IReadOnlyList<string>? Groups)
    {
        Username = this.Username;
        Domain = this.Domain;
        Sid = this.Sid;
        Groups = this.Groups;
    }
}

public sealed record AcceptResult
{
    public byte[]? OutputToken { get; init; }
    public Identity? Identity { get; init; }
    public byte[]? SessionKey { get; init; }

    public AcceptResult(byte[]? OutputToken = null, Identity? Identity = null, byte[]? SessionKey = null)
    {
        this.OutputToken = OutputToken;
        this.Identity = Identity;
        this.SessionKey = SessionKey;
    }

    public void Deconstruct(out byte[]? OutputToken, out Identity? Identity, out byte[]? SessionKey)
    {
        OutputToken = this.OutputToken;
        Identity = this.Identity;
        SessionKey = this.SessionKey;
    }
}

public interface IAuthenticator
{
    ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default);
}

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

public class InvalidNtlmMessageException
    : AuthenticationException
{
    public InvalidNtlmMessageException(string message = "ntlmssp: invalid NTLM message")
        : base(message) { }
}

public sealed class NtlmShortMessageException : InvalidNtlmMessageException
{
    public NtlmShortMessageException() : base("ntlmssp: short message") { }
}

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
