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

    private sealed class Authenticator(KerberosService service) : IAuthenticator
    {
        private bool established;

        public ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (established)
                throw new AuthenticationException("kerberos: security context already established");

            KerberosAcceptance result;
            try
            {
                result = service.Accept(token);
            }
            catch (KerberosException)
            {
                throw new LogonFailedException();
            }

            established = true;
            return ValueTask.FromResult(new AcceptResult(result.OutputToken,
                new Identity(result.Username, result.Realm, Groups: result.Groups), result.SessionKey));
        }
    }
}
