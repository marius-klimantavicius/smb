using System.Formats.Asn1;
using System.Security.Cryptography;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

namespace Smb.Kerberos;

public sealed partial class KerberosClient
{
    /// <summary>Verifies an ordinary AS reply for this client using its configured password or keytab.</summary>
    /// <param name="request">The AS request as sent, including its preauthentication data. A negotiated FAST checksum verifies its encoded bytes.</param>
    /// <param name="reply">The AS reply received for that request.</param>
    /// <remarks>
    /// Verification is offline and uses the configured clock and skew tolerance. It leaves the request,
    /// reply, and client state untouched. It can use preauthentication parameters previously learned by this client.
    /// </remarks>
    /// <exception cref="ArgumentException">The request is invalid for an ordinary AS exchange by the configured client.</exception>
    /// <exception cref="KerberosException">The client's credentials cannot verify the reply or a reply binding fails.</exception>
    public void VerifyAsReply(KdcRequest request, KdcReply reply)
    {
        KdcReplyPart part = DecryptAsReply(request, reply);
        CryptographicOperations.ZeroMemory(part.Key.Value);
        ClearReplyPreauthentication(part);
    }

    /// <summary>Decrypts and verifies an ordinary AS reply for this client using its configured password or keytab.</summary>
    /// <param name="request">The AS request as sent, including its preauthentication data. A negotiated FAST checksum verifies its encoded bytes.</param>
    /// <param name="reply">The AS reply received for that request.</param>
    /// <returns>The decoded reply part, including its session key and any encrypted PA-DATA.</returns>
    /// <remarks>
    /// This offline operation uses the configured clock and skew tolerance and may use preauthentication parameters
    /// previously learned by the client. The request, reply, sessions and credential caches are untouched.
    /// The caller owns the returned buffers and should clear the session key bytes after use.
    /// </remarks>
    /// <exception cref="ArgumentException">The request is invalid for an ordinary AS exchange by the configured client.</exception>
    /// <exception cref="KerberosException">The client's credentials cannot decrypt the reply or a reply binding fails.</exception>
    public KdcReplyPart DecryptAsReply(KdcRequest request, KdcReply reply)
    {
        ArgumentNullException.ThrowIfNull(reply);
        request = PrepareExchangeRequest(request, KdcRequestType.Authentication);
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            preauthentication.TryGetValue(request.Body.Realm, out EncryptionTypeInfo? hint);
            return DecryptAuthenticationReply(Config, request, reply, hint);
        }
        finally { gate.Release(); }
    }

    private AcquiredTicket VerifyAuthenticationReply(KerberosConfiguration configuration, KdcRequest request, KdcReply reply,
        EncryptionTypeInfo? hint, bool captureMetadata, out KdcReplyMetadata? metadata)
    {
        KdcReplyPart part = DecryptAuthenticationReply(configuration, request, reply, hint);
        try
        {
            metadata = captureMetadata ? new(part) : null;
            return ToAcquiredTicket(reply, part);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(part.Key.Value);
            throw;
        }
        finally { ClearReplyPreauthentication(part); }
    }

    private KdcReplyPart DecryptAuthenticationReply(KerberosConfiguration configuration, KdcRequest request, KdcReply reply,
        EncryptionTypeInfo? hint)
    {
        if (reply.RequestType != KdcRequestType.Authentication)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected an AS reply.");
        if (reply.Version != 5 || reply.Ticket.Version != 5)
            throw new KerberosException(KerberosErrorCode.BadVersion, "Expected a Kerberos 5 reply and ticket.");
        if (!reply.Client.Matches(Principal) || reply.ClientRealm != request.Body.Realm)
            throw new KerberosException(KerberosErrorCode.BadMatch, "Client principal or realm differs from the AS request.");
        if (request.Body.Service is not { } service || !reply.Ticket.Service.Matches(service) || reply.Ticket.Realm != request.Body.Realm)
            throw new KerberosException(KerberosErrorCode.BadMatch, "Ticket service principal or realm differs from the AS request.");

        EncryptionTypeInfo parameters = SelectEncryptionInfo(reply.Preauthentication, reply.EncryptedPart.Type)
            ?? (hint?.Type == reply.EncryptedPart.Type ? hint : new(reply.EncryptedPart.Type, null, null));
        (EncryptionKey key, _) = GetLongTermKey(reply.Client, reply.ClientRealm, reply.EncryptedPart.KeyVersion, parameters);
        try
        {
            KdcReplyPart part = reply.DecryptAsReplyPart(key);
            try
            {
                VerifyReply(configuration, request, reply, part);
                VerifyFast(request, part, key);
                return part;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(part.Key.Value);
                ClearReplyPreauthentication(part);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key.Value);
        }
    }

    private static void VerifyFast(KdcRequest request, KdcReplyPart part, EncryptionKey key)
    {
        if (!PreauthenticationData.ContainsType(request.Preauthentication, PA_REQ_ENC_PA_REP) ||
            !part.Flags.IsSet(KerberosIana.FlagIndex.EncPARep))
            return;
        PreauthenticationData[] checksums = part.Preauthentication.Where(element => element.Type == PA_REQ_ENC_PA_REP).ToArray();
        if (checksums.Length == 0 || !PreauthenticationData.ContainsType(part.Preauthentication, PA_FX_FAST))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "The KDC reply lacks FAST negotiation data.");

        byte[] encoded = request.Encode();
        int checksumType = KerberosCryptography.GetProfile(key.Type).ChecksumType;
        foreach (PreauthenticationData item in checksums)
        {
            KerberosChecksum checksum;
            try
            {
                checksum = KerberosChecksum.Decode(item.Value);
            }
            catch (Exception error) when (error is AsnContentException or OverflowException)
            {
                throw new KerberosException(KerberosErrorCode.BadIntegrity, "The KDC reply FAST checksum is malformed.", error);
            }
            try
            {
                if (checksum.Type != checksumType ||
                    !KerberosCryptography.VerifyChecksum(encoded, key, KerberosIana.KeyUsage.KEY_USAGE_AS_REQ, checksum))
                    throw new KerberosException(KerberosErrorCode.BadIntegrity, "The KDC reply FAST checksum failed verification.");
            }
            finally { CryptographicOperations.ZeroMemory(checksum.Value); }
        }
    }
}
