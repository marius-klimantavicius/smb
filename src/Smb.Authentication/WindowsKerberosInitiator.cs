using System.Runtime.Versioning;

namespace Smb.Authentication;

/// <summary>Authenticates to CIFS using the Windows identity active when this initiator is constructed.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsKerberosInitiator : IMutualAuthenticationInitiator, IDisposable
{
    private readonly KerberosSspi.Handle _credential;
    private readonly string? _servicePrincipal;
    private KerberosSspi.Handle? _context;
    private bool _authenticated;
    private bool _completed;
    private bool _disposed;

    bool IAuthenticationInitiator.HostExchangesCanCreateForOtherHosts => true;

    public string MechanismOid => SpnegoToken.KerberosOid;
    public byte[]? SessionKey => _authenticated ? KerberosSspi.GetSessionKey(_context!) : null;

    public WindowsKerberosInitiator()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows Kerberos authentication requires Windows.");

        _credential = KerberosSspi.AcquireCurrentCredential();
    }

    private WindowsKerberosInitiator(KerberosSspi.Handle credential, string servicePrincipal)
    {
        _credential = credential.Share();
        _servicePrincipal = servicePrincipal;
    }

    public WindowsKerberosInitiator CreateForHost(string host)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        host = host.TrimEnd('.');
        if (host.Length == 0 || host.IndexOfAny(['\0', '/', '\\', '@']) >= 0)
            throw new ArgumentException("Expected a CIFS server hostname.", nameof(host));

        return new WindowsKerberosInitiator(_credential, $"cifs/{host.ToLowerInvariant()}");
    }

    IAuthenticationInitiator IAuthenticationInitiator.CreateForHost(string host) => CreateForHost(host);

    public ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_servicePrincipal is null || _context is not null)
            throw new InvalidOperationException("Kerberos negotiation requires a fresh host-specific exchange.");

        _context = new KerberosSspi.Handle(credential: false);
        return ValueTask.FromResult(KerberosSspi.Initialize(_credential, _context, _servicePrincipal, default, first: true));
    }

    public ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(AcceptReply(challenge.Span));
    }

    public ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed || (_authenticated && !finalToken.IsEmpty))
            throw new AuthenticationException("Unexpected token after Kerberos mutual authentication.");

        if (!_authenticated && AcceptReply(finalToken.Span).Length != 0)
            throw new AuthenticationException("Kerberos requires another token after SMB session setup completed.");

        _completed = true;
        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<byte[]?>(KerberosSspi.Sign(AuthenticatedContext(), message.Span));
    }

    public ValueTask VerifyMicAsync(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> mic, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        KerberosSspi.Verify(AuthenticatedContext(), message.Span, mic.Span);
        return ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        _disposed = true;
        _authenticated = false;
        _context?.Dispose();
        _credential.Dispose();
    }

    private byte[] AcceptReply(ReadOnlySpan<byte> token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_context is null || _authenticated || token.IsEmpty)
            throw new AuthenticationException("Expected a Kerberos mutual authentication reply.");

        var output = KerberosSspi.Initialize(_credential, _context, _servicePrincipal!, token, first: false);
        _authenticated = true;
        return output;
    }

    private KerberosSspi.Handle AuthenticatedContext() => _authenticated ? _context! : throw new InvalidOperationException("Kerberos mutual authentication must complete first.");
}
