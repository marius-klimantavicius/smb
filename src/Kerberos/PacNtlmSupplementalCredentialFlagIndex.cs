namespace Smb.Kerberos;

/// <summary>Bit indices in the PAC NTLM supplemental credential flags field, counted from the most significant bit within each byte of the little-endian field.</summary>
public static class PacNtlmSupplementalCredentialFlagIndex
{
    /// <summary>Indicates that the LM one-way function value is present and valid.</summary>
    public const int LmOwf = 31;

    /// <summary>Indicates that the NT one-way function value is present and valid.</summary>
    public const int NtOwf = 30;
}
