using System.Net;

namespace Smb.Kerberos;

public enum GssMechanismName
{
    Kerberos,
    MicrosoftLegacyKerberos,
    Spnego,
    Iakerb
}

/// <summary>A case-sensitive GSS-API mechanism name.</summary>
public readonly record struct GssOidName
{
    public const string OIDKRB5 = "KRB5";
    public const string OIDMSLegacyKRB5 = "MSLegacyKRB5";
    public const string OIDSPNEGO = "SPNEGO";
    public const string OIDGSSIAKerb = "GSSIAKerb";

    private readonly string? _value;

    public string Value => _value ?? string.Empty;

    public GssOidName(string? value) => _value = value is "" ? null : value;

    /// <summary>Returns the dotted OID, or an empty string for an unrecognized name.</summary>
    public string ToOid() => _value switch
    {
        OIDKRB5 => Spnego.KerberosOid,
        OIDMSLegacyKRB5 => Spnego.MicrosoftKerberosOid,
        OIDSPNEGO => Spnego.SpnegoOid,
        OIDGSSIAKerb => Spnego.IakerbOid,
        _ => string.Empty
    };

    public override string ToString() => Value;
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

/// <summary>The legacy mutable ASN.1 bit string for GSS-API context flags.</summary>
[Obsolete("Use GssContextFlags for GSS context flag masks.")]
public struct GssLegacyContextFlags
{
    public byte[]? Bytes { get; set; }

    public int BitLength { get; set; }

    /// <summary>Creates a 32-bit value with four clear bytes.</summary>
    public static GssLegacyContextFlags Create() => new GssLegacyContextFlags { Bytes = new byte[4], BitLength = 32 };
}

public interface IGssContextToken
{
    byte[] Encode();

    /// <summary>Decodes a new token using this token's format.</summary>
    /// <exception cref="NotSupportedException">The token implementation does not provide an interface decoder.</exception>
    IGssContextToken Decode(ReadOnlyMemory<byte> encoding)
        => throw new NotSupportedException("This GSS context token does not support decoding through the interface.");

    GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null);
}

public interface IGssMechanism
{
    string Oid { get; }
    Task AcquireCredentialsAsync(CancellationToken cancellationToken = default);
    Task<GssInitiatorContext> InitSecurityContextAsync(CancellationToken cancellationToken = default);
    GssContextResult AcceptSecurityContext(IGssContextToken token, IPAddress? clientAddress = null);

    /// <summary>Creates a detached integrity token for the message.</summary>
    /// <exception cref="NotSupportedException">The mechanism does not support this operation.</exception>
    GssMicToken GetMic(ReadOnlySpan<byte> message)
        => throw new NotSupportedException("This GSS mechanism does not support MIC generation.");

    /// <summary>Verifies a detached integrity token against the message.</summary>
    /// <exception cref="NotSupportedException">The mechanism does not support this operation.</exception>
    bool VerifyMic(ReadOnlySpan<byte> message, GssMicToken token)
        => throw new NotSupportedException("This GSS mechanism does not support MIC verification.");

    /// <summary>Creates an integrity-protected token containing the message.</summary>
    /// <exception cref="NotSupportedException">The mechanism does not support this operation.</exception>
    GssWrapToken Wrap(ReadOnlySpan<byte> message)
        => throw new NotSupportedException("This GSS mechanism does not support wrapping messages.");

    /// <summary>Verifies the wrapped token and returns its message after successful verification.</summary>
    /// <exception cref="NotSupportedException">The mechanism does not support this operation.</exception>
    byte[] Unwrap(GssWrapToken token)
        => throw new NotSupportedException("This GSS mechanism does not support unwrapping messages.");
}

public sealed record GssInitiatorContext
{
    public IGssContextToken Token { get; init; }
    public EncryptionKey SessionKey { get; init; }

    public GssInitiatorContext(IGssContextToken Token, EncryptionKey SessionKey)
    {
        this.Token = Token;
        this.SessionKey = SessionKey;
    }

    public void Deconstruct(out IGssContextToken Token, out EncryptionKey SessionKey)
    {
        Token = this.Token;
        SessionKey = this.SessionKey;
    }
}

public sealed record GssContextResult
{
    public GssStatus Status { get; init; }
    public string? Message { get; init; }

    public KerberosAcceptance? Context { get; init; }
    public KerberosErrorMessage? ProtocolError { get; init; }
    public bool IsAuthenticated => Status == GssStatus.Complete && Context is not null;

    public GssContextResult(GssStatus Status, string? Message = null)
    {
        this.Status = Status;
        this.Message = Message;
    }

    public void Deconstruct(out GssStatus Status, out string? Message)
    {
        Status = this.Status;
        Message = this.Message;
    }

    public override string ToString() => Status.GetDescription(Message);
}

public static class GssStatusExtensions
{
    public static string GetDescription(this GssStatus status, string? message = null)
    {
        var description = status switch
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
