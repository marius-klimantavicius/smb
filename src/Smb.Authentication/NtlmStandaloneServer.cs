using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

/// <summary>Performs the raw NTLMv2 service exchange used by the standalone client reference.</summary>
public sealed class NtlmStandaloneServer : IDisposable
{
    private readonly NtlmServer server;
    private readonly Accounts accounts = new();
    private int disposed;

    public NtlmStandaloneServer(string targetName) : this(targetName, RandomNumberGenerator.Fill) { }

    internal NtlmStandaloneServer(string targetName, FillRandomBytes fillRandom)
    {
        server = new NtlmServer(accounts, targetName, fillRandom, standaloneProfile: true)
        {
            CaptureSession = true
        };
    }

    public NtlmSession? Session => server.Session;

    public void AddAccount(string user, string password) => accounts.Add(user, password);

    public async Task<byte[]> ChallengeAsync(ReadOnlyMemory<byte> negotiate, CancellationToken cancellationToken = default)
    {
        CheckDisposed();
        NtlmMessages.CheckType(negotiate.Span, NtlmMessageType.Negotiate, NtlmMessages.NegotiateHeaderLength);
        AcceptResult result = await server.AcceptAsync(negotiate, cancellationToken).ConfigureAwait(false);
        CheckDisposed();
        return result.OutputToken ?? throw new AuthenticationException("ntlmssp: challenge unavailable");
    }

    public async Task<NtlmSession> AuthenticateAsync(ReadOnlyMemory<byte> authenticate,
        CancellationToken cancellationToken = default)
    {
        CheckDisposed();
        NtlmMessages.CheckType(authenticate.Span, NtlmMessageType.Authenticate, 64);
        AcceptResult result = await server.AcceptAsync(authenticate, cancellationToken).ConfigureAwait(false);
        if (result.SessionKey is { } key)
            CryptographicOperations.ZeroMemory(key);
        NtlmSession session = Session ?? throw new LogonFailedException();
        if (Volatile.Read(ref disposed) != 0)
        {
            session.Dispose();
            CheckDisposed();
        }
        return session;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        Session?.Dispose();
        accounts.Dispose();
    }

    private void CheckDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

    private sealed class Accounts : ICredentialLookup, IDisposable
    {
        private readonly object gate = new();
        private readonly Dictionary<string, byte[]> keys = new(StringComparer.Ordinal);
        private bool disposed;

        internal void Add(string user, string password)
        {
            ArgumentException.ThrowIfNullOrEmpty(user);
            ArgumentNullException.ThrowIfNull(password);
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                byte[] encoded = Encoding.Unicode.GetBytes(password);
                try
                {
                    byte[] hash = NtlmCrypto.ComputeNtHash(encoded);
                    if (keys.TryGetValue(user, out byte[]? previous))
                        CryptographicOperations.ZeroMemory(previous);
                    keys[user] = hash;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                }
            }
        }

        public ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(
            string domain, string user, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                ReadOnlyMemory<byte>? key = null;
                if (keys.TryGetValue(user, out byte[]? hash))
                {
                    key = NtlmCrypto.HmacMd5(hash, Encoding.Unicode.GetBytes(GoUppercase.ToUpper(user)),
                        Encoding.Unicode.GetBytes(domain));
                }
                return ValueTask.FromResult(key);
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed)
                    return;
                disposed = true;
                foreach (byte[] hash in keys.Values)
                    CryptographicOperations.ZeroMemory(hash);
                keys.Clear();
            }
        }
    }
}
