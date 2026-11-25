using System.Net;
using System.Security.Cryptography;

namespace Smb.Kerberos;

/// <summary>Stores byte values under caller-selected keys in an HTTP session.</summary>
/// <remarks>Kerberos HTTP authentication uses <see cref="KerberosHttp.IdentitySessionKey"/> for its verified credentials.</remarks>
public interface IKerberosHttpSessionStore : IKerberosHttpSessions
{
    /// <summary>Returns a caller-owned value, or null when the key or session is absent.</summary>
    ValueTask<byte[]?> GetAsync(HttpListenerRequest request, string key, CancellationToken cancellationToken = default);

    /// <summary>Sets a value in the session. Copy the value if it must be retained after this operation completes.</summary>
    ValueTask SetAsync(HttpListenerContext context, string key, ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken = default);

    ValueTask<KerberosIdentity?> IKerberosHttpSessions.FindAsync(HttpListenerRequest request, CancellationToken cancellationToken)
        => KerberosHttpSessionIdentity.FindAsync(this, request, cancellationToken);

    ValueTask IKerberosHttpSessions.StoreAsync(HttpListenerContext context, KerberosIdentity identity,
        CancellationToken cancellationToken)
        => KerberosHttpSessionIdentity.StoreAsync(this, context, identity, cancellationToken);
}

internal static class KerberosHttpSessionIdentity
{
    internal static async ValueTask<KerberosIdentity?> FindAsync(IKerberosHttpSessionStore store,
        HttpListenerRequest request, CancellationToken cancellationToken)
    {
        byte[]? encoded = await store.GetAsync(request, KerberosHttp.IdentitySessionKey, cancellationToken).ConfigureAwait(false);
        if (encoded is not { Length: > 0 })
            return null;
        try
        {
            KerberosCredentials credentials = KerberosCredentials.DecodeGoGob(encoded);
            return credentials.Authenticated ? KerberosIdentity.FromCredentials(credentials) : null;
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }

    internal static async ValueTask StoreAsync(IKerberosHttpSessionStore store, HttpListenerContext context,
        KerberosIdentity identity, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(identity);
        if (identity.Credentials is not { Authenticated: true, HasPassword: false, HasKeytab: false } credentials)
            throw new InvalidOperationException("A verified Kerberos identity is required to create a session.");

        byte[] encoded = credentials.EncodeGoGob();
        try
        {
            await store.SetAsync(context, KerberosHttp.IdentitySessionKey, encoded, cancellationToken).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }
}
