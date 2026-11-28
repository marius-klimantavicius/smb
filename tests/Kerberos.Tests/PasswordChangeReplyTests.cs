using System.Buffers.Binary;
using System.Globalization;
using Smb.Kerberos;

public static class PasswordChangeReplyTests
{
    [Fact]
    public static void MatchesPinnedPasswordChangeReplies()
    {
        var upstream = KerberosTestFixtures.Hex("kpasswd-reply");
        var reply = PasswordChangeReply.Decode(upstream);
        Equal((236, 1, 140), (reply.MessageLength, reply.Version, reply.APREPLength));
        Equal((5, EncryptionType.Aes256CtsHmacSha1), (reply.Application!.Version, reply.Application.EncryptedPart.Type));
        Equal((5, EncryptionType.Aes256CtsHmacSha1), (reply.PrivateMessage!.Version, reply.PrivateMessage.EncryptedPart.Type));
        byte[] withTrailingByte = [.. upstream, 0];
        Equal(236, PasswordChangeReply.Decode(withTrailingByte).MessageLength);

        Throws<FormatException>(() => PasswordChangeReply.Decode(upstream.AsMemory(0, 5)));
        Throws<FormatException>(() => PasswordChangeReply.Decode(upstream.AsMemory(0, upstream.Length - 1)));
        foreach (var (offset, value) in new (int Offset, ushort Value)[] { (0, 5), (2, 2), (4, 231) })
        {
            var invalid = upstream.ToArray();
            BinaryPrimitives.WriteUInt16BigEndian(invalid.AsSpan(offset), value);
            Throws<FormatException>(() => PasswordChangeReply.Decode(invalid));
        }

        PasswordChangeStatus[] statuses = [PasswordChangeStatus.Success, PasswordChangeStatus.Malformed,
            PasswordChangeStatus.HardError, PasswordChangeStatus.AuthenticationError, PasswordChangeStatus.SoftError,
            PasswordChangeStatus.AccessDenied, PasswordChangeStatus.BadVersion, PasswordChangeStatus.InitialTicketRequired];

        var seen = new HashSet<PasswordChangeStatus>();
        var key = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "0123456789abcdef"u8.ToArray());
        var wrongKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "fedcba9876543210"u8.ToArray());
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "kpasswd-replies.txt")))
        {
            var row = line.Split('\t');
            var messageLength = int.Parse(row[1], CultureInfo.InvariantCulture);
            var version = int.Parse(row[2], CultureInfo.InvariantCulture);
            var appLength = int.Parse(row[3], CultureInfo.InvariantCulture);
            var status = int.Parse(row[4], CultureInfo.InvariantCulture);
            reply = PasswordChangeReply.Decode(Convert.FromHexString(row[6]));
            Equal((messageLength, version, appLength), (reply.MessageLength, reply.Version, reply.APREPLength));

            PasswordChangeResult result;
            if (row[0].StartsWith("policy-error", StringComparison.Ordinal))
            {
                Equal(true, reply.Application is null && reply.PrivateMessage is null);
                Equal(KerberosErrorCode.Generic, reply.Error!.Code);
                result = reply.ReadResult();
                Equal(result, reply.ReadResult(key));
                if (row[0] == "policy-error")
                {
                    var error = reply.Error;
                    var missing = reply with { Error = error with { Data = null } };
                    var truncated = reply with { Error = error with { Data = [0] } };
                    Throws<FormatException>(() => missing.ReadResult());
                    Throws<FormatException>(() => truncated.ReadResult());
                }
            }
            else
            {
                Equal(true, reply.Error is null);
                Equal((5, key.Type), (reply.Application!.Version, reply.Application.EncryptedPart.Type));
                Equal((5, key.Type), (reply.PrivateMessage!.Version, reply.PrivateMessage.EncryptedPart.Type));
                result = reply.ReadResult(key);
                if (row[0] == "private")
                    seen.Add(result.Status);

                if (row[0] == "private-binary")
                {
                    Throws<ArgumentNullException>(() => reply.ReadResult());

                    var failure = Throws<KerberosException>(() => reply.ReadResult(wrongKey));
                    Equal(KerberosErrorCode.BadIntegrity, failure.Code);
                }
            }

            var message = row[0] switch
            {
                "private" => "ok",
                "private-empty" => "",
                "private-binary" or "policy-error-binary" => "a\0\uFFFDé",
                "policy-error" => "policy",
                _ => throw new InvalidOperationException($"Unexpected kpasswd fixture {row[0]}."),
            };
            var (actualStatus, actualMessage) = result;
            Equal((statuses[status], message), (actualStatus, actualMessage));
            Equal(row[5], Convert.ToHexStringLower(result.MessageBytes.Span));

            var constructed = new PasswordChangeResult(statuses[status], message);
            Equal(constructed, result);
            Equal(constructed.GetHashCode(), result.GetHashCode());
        }

        Equal(true, seen.SetEquals(statuses));
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"kpasswd reply expected '{expected}', received '{actual}'.");
    }

    private static TException Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException exception)
        {
            return exception;
        }

        throw new InvalidOperationException($"kpasswd reply expected {typeof(TException).Name}.");
    }
}
