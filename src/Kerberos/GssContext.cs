using System.Net;

namespace Smb.Kerberos;

public enum GssMechanismName
{
    Kerberos,
    MicrosoftLegacyKerberos,
    Spnego,
    Iakerb
}

public static class GssMechanismIdentifiers
{
    public static string ToOid(this GssMechanismName mechanism) => mechanism switch
    {
        GssMechanismName.Kerberos => Spnego.KerberosOid,
        GssMechanismName.MicrosoftLegacyKerberos => Spnego.MicrosoftKerberosOid,
        GssMechanismName.Spnego => Spnego.SpnegoOid,
        GssMechanismName.Iakerb => Spnego.IakerbOid,
        _ => throw new ArgumentOutOfRangeException(nameof(mechanism))
    };

    public static GssMechanismName? FromOid(string? oid) => oid switch
    {
        Spnego.KerberosOid => GssMechanismName.Kerberos,
        Spnego.MicrosoftKerberosOid => GssMechanismName.MicrosoftLegacyKerberos,
        Spnego.SpnegoOid => GssMechanismName.Spnego,
        Spnego.IakerbOid => GssMechanismName.Iakerb,
        _ => null
    };
}

public interface IGssContextToken
{
    byte[] Encode();
    GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null);
}

public interface IGssMechanism
{
    string Oid { get; }
    Task AcquireCredentialsAsync(CancellationToken cancellationToken = default);
    Task<GssInitiatorContext> InitSecurityContextAsync(CancellationToken cancellationToken = default);
    GssContextResult AcceptSecurityContext(IGssContextToken token, IPAddress? clientAddress = null);
}

public sealed record GssInitiatorContext(IGssContextToken Token, EncryptionKey SessionKey);

public sealed record GssContextResult(GssStatus Status, string? Message = null)
{
    public KerberosAcceptance? Context { get; init; }
    public KerberosErrorMessage? ProtocolError { get; init; }
    public bool IsAuthenticated => Status == GssStatus.Complete && Context is not null;

    public override string ToString() => Status.GetDescription(Message);
}

public static class GssStatusExtensions
{
    public static string GetDescription(this GssStatus status, string? message = null)
    {
        string description = status switch
        {
            GssStatus.BadBindings => "channel binding mismatch",
            GssStatus.BadMechanism => "unsupported mechanism requested",
            GssStatus.BadName => "invalid name provided",
            GssStatus.BadNameType => "name of unsupported type provided",
            GssStatus.BadStatus => "invalid input status selector",
            GssStatus.BadSignature => "token had invalid integrity check",
            GssStatus.BadMic => "preferred alias for GSS_S_BAD_SIG",
            GssStatus.ContextExpired => "specified security context expired",
            GssStatus.CredentialsExpired => "expired credentials detected",
            GssStatus.DefectiveCredential => "defective credential detected",
            GssStatus.DefectiveToken => "defective token detected",
            GssStatus.Failure => "failure, unspecified at GSS-API level",
            GssStatus.NoContext => "no valid security context specified",
            GssStatus.NoCredentials => "no valid credentials provided",
            GssStatus.BadProtectionQuality => "unsupported QOP valu",
            GssStatus.Unauthorized => "operation unauthorized",
            GssStatus.Unavailable => "operation unavailable",
            GssStatus.DuplicateElement => "duplicate credential element requested",
            GssStatus.NotMechanismName => "name contains multi-mechanism elements",
            GssStatus.Complete => "normal completion",
            GssStatus.ContinueNeeded => "continuation call to routine required",
            GssStatus.DuplicateToken => "duplicate per-message token detected",
            GssStatus.OldToken => "timed-out per-message token detected",
            GssStatus.UnsequencedToken => "reordered (early) per-message token detected",
            GssStatus.GapToken => "skipped predecessor token(s) detected",
            _ => "unknown GSS-API error status"
        };
        return string.IsNullOrEmpty(message) ? description : $"{description}: {message}";
    }
}
