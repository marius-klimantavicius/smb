namespace Smb.Authentication;

/// <summary>Applies a local identity callback after a successful authenticated exchange.</summary>
public static class AuthenticationCallbacks
{
    public static AuthenticatorFactory WithVerifiedIdentity(AuthenticatorFactory createAuthenticator,
        Func<Identity, CancellationToken, ValueTask<Identity>> onVerified)
    {
        ArgumentNullException.ThrowIfNull(createAuthenticator);
        ArgumentNullException.ThrowIfNull(onVerified);
        return () => new LocalAuthentication(createAuthenticator(), onVerified);
    }

    private sealed class LocalAuthentication : IAuthenticator
    {
        private readonly IAuthenticator _authenticator;
        private readonly Func<Identity, CancellationToken, ValueTask<Identity>> _onVerified;

        public LocalAuthentication(IAuthenticator authenticator,
            Func<Identity, CancellationToken, ValueTask<Identity>> onVerified)
        {
            _authenticator = authenticator;
            _onVerified = onVerified;
        }

        public async ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            var result = await _authenticator.AcceptAsync(token, cancellationToken).ConfigureAwait(false);
            if (result.Identity is null || result.SessionKey is not { Length: > 0 })
                return result;

            cancellationToken.ThrowIfCancellationRequested();
            var identity = await _onVerified(result.Identity, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (identity is null)
                throw new LogonFailedException();

            return result with { Identity = identity };
        }
    }
}
