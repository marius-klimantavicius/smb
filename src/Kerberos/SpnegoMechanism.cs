using System.Formats.Asn1;
using System.Net;

namespace Smb.Kerberos;

public sealed class SpnegoMechanism : IGssMechanism
{
    private readonly KerberosClient? client;
    private readonly string? servicePrincipal;
    private readonly KerberosService? service;

    public SpnegoMechanism(KerberosClient client, string servicePrincipal)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePrincipal);
        this.client = client;
        this.servicePrincipal = servicePrincipal;
    }

    public SpnegoMechanism(KerberosService service)
        => this.service = service ?? throw new ArgumentNullException(nameof(service));

    public string Oid => Spnego.SpnegoOid;

    /// <summary>Writes a line to the configured service logger.</summary>
    /// <remarks>Initiator mechanisms have no service logger. Uses invariant composite formatting with arguments and ensures a final line feed.</remarks>
    public void Log(string format, params object?[] arguments)
        => service?.Log(format, arguments);

    public Task AcquireCredentialsAsync(CancellationToken cancellationToken = default)
        => Initiator.AffirmLoginAsync(cancellationToken);

    public async Task<GssInitiatorContext> InitSecurityContextAsync(CancellationToken cancellationToken = default)
    {
        var (token, sessionKey, _) = await Initiator.CreateApplicationContextAsync(servicePrincipal!,
            GssContextFlags.Integrity | GssContextFlags.Confidentiality, false, cancellationToken).ConfigureAwait(false);
        return new GssInitiatorContext(new SpnegoToken(SpnegoInitialToken.FromKerberos(token)), sessionKey);
    }

    public GssContextResult AcceptSecurityContext(IGssContextToken token, IPAddress? clientAddress = null)
    {
        if (service is null)
            return new GssContextResult(GssStatus.NoCredentials, "A Kerberos acceptor is required to accept an SPNEGO context.");
        if (token is not SpnegoToken negotiation)
            return new GssContextResult(GssStatus.DefectiveToken, "Expected a SPNEGO context token.");
        if (negotiation.Initial is { } initial && !Spnego.IsKerberosMechanism(initial.Mechanisms.FirstOrDefault()))
            return new GssContextResult(GssStatus.DefectiveToken, "Expected a Kerberos mechanism as the first SPNEGO offer.");
        if (negotiation.Response is { } response && !Spnego.IsKerberosMechanism(response.SupportedMechanism))
            return new GssContextResult(GssStatus.DefectiveToken, "Expected a Kerberos mechanism in the SPNEGO response.");
        return negotiation.Verify(service, clientAddress);
    }

    public GssContextResult AcceptSecurityContext(ReadOnlyMemory<byte> token, IPAddress? clientAddress = null)
    {
        try { return AcceptSecurityContext(SpnegoToken.Decode(token), clientAddress); }
        catch (Exception exception) when (exception is AsnContentException or KerberosException or OverflowException)
        {
            return new GssContextResult(GssStatus.DefectiveToken, exception.Message);
        }
    }

    private KerberosClient Initiator => client ?? throw new InvalidOperationException("A Kerberos initiator is required.");
}
