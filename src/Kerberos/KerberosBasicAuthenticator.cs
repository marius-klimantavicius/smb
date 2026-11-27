namespace Smb.Kerberos;

public interface IKerberosAuthenticator
{
    string Mechanism { get; }
    Task<KerberosIdentity> AuthenticateAsync(CancellationToken cancellationToken = default);
}

public sealed class KerberosBasicAuthenticator
    : IKerberosAuthenticator
{
    private readonly string _authorization;
    private readonly string _servicePrincipal;
    private readonly KerberosConfiguration _configuration;
    private readonly KerberosService _service;
    private readonly KerberosClientOptions? _options;

    public string Mechanism => "Kerberos Basic";

    public KerberosBasicAuthenticator(string authorization, string servicePrincipal,
        KerberosConfiguration configuration, KerberosService service, KerberosClientOptions? options = null)
    {
        _authorization = authorization;
        _servicePrincipal = servicePrincipal;
        _configuration = configuration;
        _service = service;
        _options = options;
    }

    public Task<KerberosIdentity> AuthenticateAsync(CancellationToken cancellationToken = default)
        => KerberosHttp.AuthenticateBasicAsync(_authorization, _servicePrincipal, _configuration, _service, _options,
            cancellationToken);
}
