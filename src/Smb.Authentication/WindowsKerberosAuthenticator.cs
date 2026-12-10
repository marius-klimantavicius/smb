using System.Runtime.Versioning;

namespace Smb.Authentication;

/// <summary>Accepts SMB Kerberos authentication using the Windows service identity's credentials.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsKerberosAuthenticator : IAuthenticator, IDisposable
{
    private KerberosSspi.Handle? _credential;
    private KerberosSspi.Handle? _context;
    private bool _disposed;

    private WindowsKerberosAuthenticator() { }

    public static AuthenticatorFactory CreateFactory()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows Kerberos authentication requires Windows.");

        return static () => new WindowsKerberosAuthenticator();
    }

    public ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (token.IsEmpty)
                throw new LogonFailedException();

            var first = _context is null;
            _credential ??= KerberosSspi.AcquireInboundCredential();
            _context ??= new KerberosSspi.Handle(credential: false);

            var reply = KerberosSspi.Accept(_credential, _context, token.Span, first, out var complete);
            if (!complete)
                return ValueTask.FromResult(new AcceptResult(reply));

            var identity = KerberosSspi.GetClientIdentity(_context);
            var key = KerberosSspi.GetSessionKey(_context);
            Dispose();
            return ValueTask.FromResult(new AcceptResult(reply, identity, key));
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _context?.Dispose();
        _credential?.Dispose();
    }
}
