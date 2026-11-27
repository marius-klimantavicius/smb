namespace Smb.Kerberos;

/// <summary>The plaintext timestamp and optional microseconds in PA-ENC-TS-ENC.</summary>
public sealed record PreauthenticationTimestamp
{
    public DateTimeOffset Time { get; init; }
    public int? Microseconds { get; init; }

    public PreauthenticationTimestamp(DateTimeOffset Time, int? Microseconds = null)
    {
        this.Time = Time;
        this.Microseconds = Microseconds;
    }

    public void Deconstruct(out DateTimeOffset Time, out int? Microseconds)
    {
        Time = this.Time;
        Microseconds = this.Microseconds;
    }

    /// <summary>Samples the UTC clock and omits the optional integer when the computed microseconds are zero.</summary>
    public static PreauthenticationTimestamp Create(TimeProvider? clock = null)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow().ToUniversalTime();
        // Go truncates Unix microseconds toward zero before subtracting the whole Unix seconds.
        var unixTicks = now.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
        var microseconds = (int)(unixTicks / TimeSpan.TicksPerMicrosecond - now.ToUnixTimeSeconds() * 1_000_000);
        return new PreauthenticationTimestamp(now, microseconds == 0 ? null : microseconds);
    }

    /// <summary>Decodes the timestamp, retaining the distinction between an absent integer and an explicit zero.</summary>
    public static PreauthenticationTimestamp Decode(ReadOnlyMemory<byte> encoding)
        => KerberosAsn.Decode(encoding, static reader =>
        {
            var sequence = reader.ReadSequence();
            var time = KerberosAsn.ReadTime(sequence, 0);
            int? microseconds = KerberosAsn.HasField(sequence, 1) ? KerberosAsn.ReadInt(sequence, 1) : null;
            sequence.ThrowIfNotEmpty();
            return new PreauthenticationTimestamp(time, microseconds);
        });

    /// <summary>Encodes the UTC time at whole-second precision and writes the microsecond field when it is present.</summary>
    public byte[] Encode() => KerberosAsn.Encode(writer =>
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteTime(writer, 0, Time);
            if (Microseconds is int microseconds)
                KerberosAsn.WriteInt(writer, 1, microseconds);
        }
    });
}
