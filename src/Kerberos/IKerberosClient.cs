namespace Smb.Kerberos;

/// <summary>Creates Kerberos authentication tokens for a target service.</summary>
public interface IKerberosClient
{
    Task<KerberosClientContext> CreateSpnegoTokenAsync(
        string servicePrincipal,
        GssContextFlags flags = GssContextFlags.Integrity | GssContextFlags.Confidentiality,
        bool useSubkey = false,
        bool wrapSpnego = true,
        CancellationToken cancellationToken = default);
}
