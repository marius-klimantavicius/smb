using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

/// <summary>Performs the raw NTLMv2 service exchange used by the standalone client reference.</summary>
public sealed class NtlmStandaloneServer : IDisposable
{
    private readonly NtlmServer _server;
    private readonly Accounts _accounts = new Accounts();
    private int _disposed;

    public NtlmSession? Session => _server.Session;

    public NtlmStandaloneServer(string targetName) : this(targetName, RandomNumberGenerator.Fill) { }

    internal NtlmStandaloneServer(string targetName, FillRandomBytes fillRandom)
    {
        _server = new NtlmServer(_accounts, targetName, fillRandom, standaloneProfile: true)
        {
            CaptureSession = true,
        };
    }

    public void AddAccount(string user, string password) => _accounts.Add(user, password);

    public async Task<byte[]> ChallengeAsync(ReadOnlyMemory<byte> negotiate, CancellationToken cancellationToken = default)
    {
        CheckDisposed();
        NtlmMessages.CheckType(negotiate.Span, NtlmMessageType.Negotiate, NtlmMessages.NegotiateHeaderLength);
        var result = await _server.AcceptAsync(negotiate, cancellationToken).ConfigureAwait(false);
        CheckDisposed();
        return result.OutputToken ?? throw new AuthenticationException("ntlmssp: challenge unavailable");
    }

    public async Task<NtlmSession> AuthenticateAsync(ReadOnlyMemory<byte> authenticate,
        CancellationToken cancellationToken = default)
    {
        CheckDisposed();
        NtlmMessages.CheckType(authenticate.Span, NtlmMessageType.Authenticate, 64);
        var result = await _server.AcceptAsync(authenticate, cancellationToken).ConfigureAwait(false);
        if (result.SessionKey is { } key)
            CryptographicOperations.ZeroMemory(key);
        var session = Session ?? throw new LogonFailedException();
        if (Volatile.Read(ref _disposed) != 0)
        {
            session.Dispose();
            CheckDisposed();
        }
        return session;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Session?.Dispose();
        _accounts.Dispose();
    }

    private void CheckDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    private sealed class Accounts : ICredentialLookup, IDisposable
    {
        private readonly object _gate = new object();
        private readonly Dictionary<string, byte[]> _keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        private bool _disposed;

        public ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(
            string domain, string user, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                ReadOnlyMemory<byte>? key = null;
                if (_keys.TryGetValue(user, out var hash))
                {
                    key = NtlmCrypto.HmacMd5(hash, Encoding.Unicode.GetBytes(GoUppercase.ToUpper(user)),
                        Encoding.Unicode.GetBytes(domain));
                }
                return ValueTask.FromResult(key);
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed)
                    return;
                _disposed = true;
                foreach (var hash in _keys.Values)
                    CryptographicOperations.ZeroMemory(hash);
                _keys.Clear();
            }
        }

        internal void Add(string user, string password)
        {
            ArgumentException.ThrowIfNullOrEmpty(user);
            ArgumentNullException.ThrowIfNull(password);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                var encoded = Encoding.Unicode.GetBytes(password);
                try
                {
                    var hash = NtlmCrypto.ComputeNtHash(encoded);
                    if (_keys.TryGetValue(user, out var previous))
                        CryptographicOperations.ZeroMemory(previous);
                    _keys[user] = hash;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                }
            }
        }
    }
}
