using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Kerberos;

namespace Smb.Server;

/// <summary>Adapts an independent Kerberos service to SMB session setup.</summary>
public static class KerberosAuthentication
{
    public static AuthenticatorFactory CreateFactory(Keytab keytab, KerberosServiceOptions? options = null)
    {
        var service = new KerberosService(keytab, options ?? new KerberosServiceOptions { RequireValidPac = false });
        return () => new Authenticator(service);
    }

    private sealed class Authenticator : IAuthenticator
    {
        private readonly KerberosService _service;

        private bool _established;

        public Authenticator(KerberosService service)
        {
            _service = service;
        }

        public ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_established)
                throw new AuthenticationException("kerberos: security context already established");

            KerberosAcceptance result;
            try
            {
                result = _service.AcceptWithMutualAuthentication(token);
            }
            catch (KerberosException)
            {
                throw new LogonFailedException();
            }

            var sessionKey = result.SessionKey;
            // Apply SMB's 128-bit GSS session key rule to the negotiated mutual context.
            if (result.MutualAuthentication && sessionKey.Length > 16)
            {
                sessionKey = result.SessionKey[..16];
                CryptographicOperations.ZeroMemory(result.SessionKey);
            }

            _established = true;
            return ValueTask.FromResult(new AcceptResult(result.OutputToken,
                new Identity(result.Username, result.Realm, groups: result.Groups), sessionKey));
        }
    }
}
