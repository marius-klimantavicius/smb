namespace Smb.Authentication;

public delegate IAuthenticator AuthenticatorFactory();

public sealed record Identity
{
    public string Username { get; init; }
    public string Domain { get; init; }
    public string Sid { get; init; }
    public IReadOnlyList<string>? Groups { get; init; }

    public Identity(string username, string domain = "", string sid = "", IReadOnlyList<string>? groups = null)
    {
        Username = username;
        Domain = domain;
        Sid = sid;
        Groups = groups;
    }
}

public sealed record AcceptResult
{
    public byte[]? OutputToken { get; init; }
    public Identity? Identity { get; init; }
    public byte[]? SessionKey { get; init; }

    public AcceptResult(byte[]? outputToken = null, Identity? identity = null, byte[]? sessionKey = null)
    {
        OutputToken = outputToken;
        Identity = identity;
        SessionKey = sessionKey;
    }
}

public interface IAuthenticator
{
    ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default);
}

public interface ICredentialLookup
{
    ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(string domain, string user, CancellationToken cancellationToken = default);
}

/// <summary>Drives one client authentication exchange. Await each operation before starting the next.</summary>
public interface IAuthenticationInitiator
{
    string MechanismOid { get; }
    byte[]? SessionKey { get; }

    /// <summary>Whether a host exchange can create exchanges for other hosts using the same credential selection policy.
    /// When true, the dialer may retain the origin exchange until the session is disposed.
    /// The default routes every host through this initiator.</summary>
    bool HostExchangesCanCreateForOtherHosts => false;

    /// <summary>Creates an independent exchange for a host, or returns null for a single-use initiator.
    /// The caller owns the returned instance.</summary>
    IAuthenticationInitiator? CreateForHost(string host) => null;

    ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken = default);
    ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken = default);
    ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken = default);
    ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default);
}

/// <summary>Verifies the acceptor's proof of identity and optional SPNEGO mechanism list MIC.</summary>
public interface IMutualAuthenticationInitiator : IAuthenticationInitiator
{
    ValueTask VerifyMicAsync(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> mic, CancellationToken cancellationToken = default);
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
        public ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(new AcceptResult(identity: new Identity("guest")));
        }
    }
}
