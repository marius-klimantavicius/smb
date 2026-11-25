namespace Smb.Kerberos;

public interface IKerberosAuthenticator
{
    string Mechanism { get; }
    Task<KerberosIdentity> AuthenticateAsync(CancellationToken cancellationToken = default);
}

public sealed class KerberosBasicAuthenticator(string authorization, string servicePrincipal,
    KerberosConfiguration configuration, KerberosService service, KerberosClientOptions? options = null)
    : IKerberosAuthenticator
{
    public string Mechanism => "Kerberos Basic";

    public Task<KerberosIdentity> AuthenticateAsync(CancellationToken cancellationToken = default)
        => KerberosHttp.AuthenticateBasicAsync(authorization, servicePrincipal, configuration, service, options,
            cancellationToken);
}
