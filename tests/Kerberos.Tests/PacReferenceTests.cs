using System.Buffers.Binary;
using System.Globalization;
using Smb.Kerberos;

internal static class PacReferenceTests
{
    private const string TestDomain = "S-1-5-21-3167651404-3865080224-2280184895";
    private const string MicrosoftDomain = "S-1-5-21-397955417-626881126-188441444";
    private const string TrustDomain = "S-1-5-21-2284869408-3503417140-1141177250";
    private const string ResourceDomain = "S-1-5-21-3062750306-1230139592-1973306805";
    private const uint ResourceGroup = 536870919;

    internal static void Run(Func<string, byte[]> fixture, EncryptionKey serviceKey)
    {
        CheckDataFixtures();
        CheckDecodeBounds();
        CheckCredentialsInfo();
        byte[] encoded = fixture("pac");
        KerberosPac pac = DecodeSnapshot("pac", encoded);
        CheckBufferDirectory(pac, encoded);

        byte[] expectedChecksumInput = fixture("pac-checksum-input");
        var (verified, checksumInput) = pac.VerifyWithChecksumInput(serviceKey);
        Equal(true, checksumInput.Span.SequenceEqual(expectedChecksumInput));
        var (_, repeatedInput) = pac.VerifyWithChecksumInput(serviceKey);
        Equal(true, repeatedInput.Span.SequenceEqual(expectedChecksumInput));
        Equal(false, checksumInput.Equals(repeatedInput));
        Equal<PacCredentialsInfo?>(null, pac.CredentialsInfo);
        CheckData("pac after verification", pac, encoded);
        var authorization = AuthorizationData.Decode(fixture("pac-authorization-data"));
        AuthorizationData wrapper = authorization.Single();
        Equal(KerberosIana.AuthorizationDataType.ADIfRelevant, wrapper.Type);
        AuthorizationData embedded = AuthorizationData.Decode(wrapper.Data).Single();
        Equal(KerberosIana.AuthorizationDataType.ADWin2KPAC, embedded.Type);
        if (!embedded.Data.AsSpan().SequenceEqual(encoded))
            throw new InvalidOperationException("The upstream authorization data did not contain the expected PAC.");
        KerberosPac embeddedPac = DecodeSnapshot("pac-authorization-data", embedded.Data);
        CheckBufferDirectory(embeddedPac, embedded.Data);
        var (_, embeddedChecksumInput) = embeddedPac.VerifyWithChecksumInput(serviceKey);
        Equal(true, embeddedChecksumInput.Span.SequenceEqual(expectedChecksumInput));
        VerifiedKerberosPac found = KerberosPac.FindAndVerify(authorization, serviceKey, logger: null)
            ?? throw new InvalidOperationException("PAC lookup did not find the signed upstream PAC.");
        Equal(verified.Client, found.Client);
        Equal(verified.UpnDns, found.UpnDns);
        if (found.Logon.EffectiveName != verified.Logon.EffectiveName || !found.GroupSids.SequenceEqual(verified.GroupSids))
            throw new InvalidOperationException("PAC lookup returned unexpected logon information.");

        CheckClientMetadata(pac, verified);
        CheckValidationInfo(fixture, pac.Buffers.Single(buffer => buffer.Type == 1).Data.Span, verified);
        CheckReservedMetadata(pac, verified.Logon);
        CheckUserFlagIndices(verified.Logon.UserFlags);
        CheckSignatures(pac);
        CheckVerificationFailures(encoded, serviceKey);
        CheckClaims(fixture);
    }

    private static void CheckDataFixtures()
    {
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "pac-data.txt")))
        {
            string[] columns = line.Split('\t');
            DecodeSnapshot(columns[0], Convert.FromHexString(columns[1]));
        }
    }

    private static void CheckCredentialsInfo()
    {
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "pac-credentials-info.txt")))
        {
            string[] columns = line.Split('\t');
            byte[] wire = Convert.FromHexString(columns[1]);
            if (columns[2] != "envelope")
            {
                PacCredentialsInfo partial = RejectCredentialsInfo(() => KerberosPac.DecodeCredentialsInfo(wire), columns[6]);
                Equal(uint.Parse(columns[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture), partial.Version);
                Equal(uint.Parse(columns[4], NumberStyles.HexNumber, CultureInfo.InvariantCulture), partial.EType);
                Equal(0, partial.PACCredentialDataEncrypted.Length);
                continue;
            }

            byte[] encodedPac = [.. Convert.FromHexString("010000000000000002000000000000001800000000000000"), .. wire];
            BinaryPrimitives.WriteUInt32LittleEndian(encodedPac.AsSpan(12), (uint)wire.Length);
            KerberosPac pac = KerberosPac.Decode(encodedPac);
            PacCredentialsInfo standalone = KerberosPac.DecodeCredentialsInfo(wire);
            PacCredentialsInfo fromPac = pac.CredentialsInfo
                ?? throw new InvalidOperationException("Expected a type-2 PAC buffer.");
            Array.Clear(wire);
            Array.Clear(encodedPac);

            uint version = uint.Parse(columns[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            uint eType = uint.Parse(columns[4], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            string payload = columns[5] == "-" ? "" : columns[5];
            foreach (PacCredentialsInfo info in new[] { standalone, fromPac })
            {
                Equal(version, info.Version);
                Equal(eType, info.EType);
                Equal(payload, Convert.ToHexString(info.PACCredentialDataEncrypted.Span));
            }
        }

        byte[] callerBytes = [0xA5, 0x5A];
        var constructed = new PacCredentialsInfo(0x89ABCDEF, uint.MaxValue, callerBytes);
        Array.Clear(callerBytes);
        Equal(0x89ABCDEFu, constructed.Version);
        Equal(uint.MaxValue, constructed.EType);
        Equal("A55A", Convert.ToHexString(constructed.PACCredentialDataEncrypted.Span));

        foreach (int size in new[] { 4087, 4088, 4089, 4096, 8192 })
        {
            byte[] envelope = new byte[8 + size];
            envelope[4] = 18;
            envelope.AsSpan(8).Fill(0xA5);
            if (size <= 4088)
            {
                Equal(true, KerberosPac.DecodeCredentialsInfo(envelope).PACCredentialDataEncrypted.Span
                    .SequenceEqual(envelope.AsSpan(8)));
                continue;
            }
            byte[] expected = new byte[size];
            expected.AsSpan(0, 4088).Fill(0xA5);
            PacCredentialsInfo partial = RejectCredentialsInfo(() => KerberosPac.DecodeCredentialsInfo(envelope),
                "error reading PAC Credetials Data: error reading bytes from stream: <nil>");
            Equal(18u, partial.EType);
            Equal(true, partial.PACCredentialDataEncrypted.Span.SequenceEqual(expected));
        }

        // Type 2 is decoded on explicit inspection of the directory entry.
        KerberosPac truncated = KerberosPac.Decode(Convert.FromHexString(
            "010000000000000002000000010000001800000000000000A5"));
        Equal(1, truncated.Buffers.Count);
        RejectCredentialsInfo(() => truncated.CredentialsInfo, "error reading bytes from stream: <nil>");
    }

    private static PacCredentialsInfo RejectCredentialsInfo(Func<PacCredentialsInfo?> decode, string message)
    {
        try { decode(); }
        catch (PacCredentialsInfoException exception) when (exception.Message == message) { return exception.PartialValue; }
        throw new InvalidOperationException($"Expected PAC credential information decoding to fail with '{message}'.");
    }

    private static KerberosPac DecodeSnapshot(string name, byte[] encoded)
    {
        byte[] input = [0xA5, .. encoded, 0x5A];
        KerberosPac pac = KerberosPac.Decode(input.AsMemory(1, encoded.Length));
        Array.Fill(input, (byte)0xFF);
        CheckData(name, pac, encoded);
        return pac;
    }

    private static void CheckData(string name, KerberosPac pac, ReadOnlySpan<byte> encoded)
    {
        if (!pac.Data.Span.SequenceEqual(encoded))
            throw new InvalidOperationException($"The decoded PAC did not retain its complete original encoding for {name}.");
    }

    private static void CheckDecodeBounds()
    {
        Reject(new byte[7], "Truncated PAC header.");

        byte[] encoded = new byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(encoded, 1);
        Reject(encoded.AsMemory(0, 23), "Truncated PAC buffer directory.");

        BinaryPrimitives.WriteUInt64LittleEndian(encoded.AsSpan(16), (ulong)encoded.Length);
        Equal(true, KerberosPac.Decode(encoded).Buffers.Single().Data.IsEmpty);
        BinaryPrimitives.WriteUInt32LittleEndian(encoded.AsSpan(12), 1);
        Reject(encoded, "A PAC buffer exceeds the encoded PAC.");
        BinaryPrimitives.WriteUInt64LittleEndian(encoded.AsSpan(16), ulong.MaxValue);
        Reject(encoded, "A PAC buffer exceeds the encoded PAC.");

        static void Reject(ReadOnlyMemory<byte> input, string message)
        {
            try { KerberosPac.Decode(input); }
            catch (FormatException exception) when (exception.Message == message) { return; }
            throw new InvalidOperationException($"Expected PAC decoding to reject the input with '{message}'.");
        }
    }

    private static void CheckBufferDirectory(KerberosPac pac, ReadOnlySpan<byte> encoded)
    {
        (uint Type, ulong Offset, int Length)[] expected =
        [
            (1, 88, 552), (10, 640, 28), (12, 672, 88), (6, 760, 16), (7, 776, 20)
        ];
        Equal(0u, pac.Version);
        Equal(expected.Length, pac.Buffers.Count);
        for (int index = 0; index < expected.Length; index++)
        {
            PacBuffer buffer = pac.Buffers[index];
            var (type, offset, length) = expected[index];
            Equal(type, buffer.Type);
            Equal(offset, buffer.Offset);
            Equal(length, buffer.Data.Length);
            if (!buffer.Data.Span.SequenceEqual(encoded.Slice((int)offset, length)))
                throw new InvalidOperationException($"Unexpected payload for upstream PAC buffer type {type}.");
        }
    }

    private static void CheckClientMetadata(KerberosPac pac, VerifiedKerberosPac verified)
    {
        ReadOnlySpan<byte> client = pac.Buffers.Single(buffer => buffer.Type == 10).Data.Span;
        var expectedClient = new PacClientInfo(new DateTimeOffset(2017, 5, 6, 15, 53, 11, TimeSpan.Zero).ToFileTime(), "testuser1")
        {
            NameLength = 18
        };
        Equal(expectedClient, KerberosPac.DecodeClientInfo(client));
        Equal(expectedClient, verified.Client);
        byte[] oddClient = [.. client, 0xA5];
        BinaryPrimitives.WriteUInt16LittleEndian(oddClient.AsSpan(8), 19);
        Equal(expectedClient with { NameLength = 19 }, KerberosPac.DecodeClientInfo(oddClient));

        ReadOnlySpan<byte> upn = pac.Buffers.Single(buffer => buffer.Type == 12).Data.Span;
        var expectedUpn = new PacUpnDnsInfo("testuser1@test.gokrb5", "TEST.GOKRB5", 0)
        {
            UpnLength = 42, UpnOffset = 16, DnsDomainNameLength = 22, DnsDomainNameOffset = 64
        };
        Equal(expectedUpn, KerberosPac.DecodeUpnDnsInfo(upn));
        Equal(expectedUpn, verified.UpnDns);

        byte[] oddUpn = [.. upn[..12], 0xA5, .. upn[12..]];
        BinaryPrimitives.WriteUInt16LittleEndian(oddUpn, 43);
        BinaryPrimitives.WriteUInt16LittleEndian(oddUpn.AsSpan(2), 17);
        BinaryPrimitives.WriteUInt16LittleEndian(oddUpn.AsSpan(4), 23);
        BinaryPrimitives.WriteUInt16LittleEndian(oddUpn.AsSpan(6), 65);
        oddUpn[17 + 42] = 0xA5;
        oddUpn[65 + 22] = 0x5A;
        Equal(expectedUpn with { UpnLength = 43, UpnOffset = 17, DnsDomainNameLength = 23, DnsDomainNameOffset = 65 },
            KerberosPac.DecodeUpnDnsInfo(oddUpn));
    }

    private static void CheckValidationInfo(Func<string, byte[]> fixture, ReadOnlySpan<byte> testLogon, VerifiedKerberosPac verified)
    {
        byte[] microsoftLogon = fixture("pac-logon-ms");
        CheckFixtureSessionKey(microsoftLogon, "Microsoft");
        var microsoft = KerberosPac.DecodeLogonInfo(microsoftLogon);
        AssertLogon(microsoft, new(
            127906621709256401, long.MaxValue, long.MaxValue, 127871522948371479, 127872386948371479, 127932002948371479,
            "lzhu", "Liqiang(Larry) Zhu", "ntds2.bat", "", "", "", 4180, 0, 2914711, 513, 32,
            "NTDEV-DC-05", "NTDEV", MicrosoftDomain, 16, 0, 0, 0, 0,
            Groups(3392609, 2999049, 3322974, 513, 2931095, 3338539, 3354830, 3026599, 3338538, 2931096, 3392610,
                3342740, 3392630, 3014318, 2937394, 3278870, 3038018, 3322975, 3513546, 2966661, 3338434, 3271401,
                3051245, 3271606, 3026603, 3018354),
            [new("S-1-5-21-773533881-1816936887-355810188-513", 7),
                .. ResourceSids(MicrosoftDomain, 3101812, 3291368, 3291341, 3322973, 3479105, 3271400, 3283393,
                    3338537, 3038991, 3037999, 3248111, 3038983)], "S-1-0", []));

        CheckFixtureSessionKey(testLogon, "TEST");
        PacLogonInfo expectedTestLogon = new(
            131385595918257669, long.MaxValue, long.MaxValue, 131385289889687500, 131386153889687500, long.MaxValue,
            "testuser1", "Test1 User1", "", "", "", "", 216, 0, 1105, 513, 32,
            "ADDC", "TEST", TestDomain, 528, 0, 0, 0, 0, Groups(513, 1108, 1109, 1115, 1116),
            ResourceSids(TestDomain, 1114, 1111), "S-1-0", []);
        AssertLogon(KerberosPac.DecodeLogonInfo(testLogon), expectedTestLogon);
        AssertLogon(verified.Logon, expectedTestLogon);
        if (!verified.GroupSids.SequenceEqual(new[] { 513, 1108, 1109, 1115, 1116, 1114, 1111 }
            .Select(rid => $"{TestDomain}-{rid}")))
            throw new InvalidOperationException("Unexpected verified PAC group SIDs.");

        byte[] trustLogon = fixture("pac-logon-trust");
        CheckFixtureSessionKey(trustLogon, "domain trust");
        var trust = KerberosPac.DecodeLogonInfo(trustLogon);
        AssertLogon(trust, new(
            131524562210524099, long.MaxValue, long.MaxValue, 131521417762202823, 131522281762202823, long.MaxValue,
            "testuser1", "Test1 User1", "", "", "", "", 46, 0, 1106, 513, 544,
            "UDC", "USER", TrustDomain, 528, 0, 0, 0, 0, Groups(1110, 513, 1109), [new("S-1-18-1", 7)],
            ResourceDomain, [new(1107, ResourceGroup), new(1108, ResourceGroup)]));
        Equal(true, new KerberosFlags(trust.UserFlags).IsSet(PacUserFlagIndex.ResourceGroupIds));
        string[] trustGroups = [$"{TrustDomain}-1110", $"{TrustDomain}-513", $"{TrustDomain}-1109", "S-1-18-1",
            $"{ResourceDomain}-1107", $"{ResourceDomain}-1108"];
        if (!trust.GetGroupSids().SequenceEqual(trustGroups))
            throw new InvalidOperationException("Unexpected domain-trust PAC group SIDs.");
    }

    private static void CheckFixtureSessionKey(ReadOnlySpan<byte> encoding, string fixture)
    {
        // In these NDR vectors, two eight-byte blocks follow the fixed UserFlags field.
        const int sessionKeyOffset = 140;
        const int sessionKeyLength = 16;
        if (encoding.Slice(sessionKeyOffset, sessionKeyLength).ContainsAnyExcept((byte)0))
            throw new InvalidOperationException($"Expected two zero blocks in the {fixture} PAC fixture.");
    }

    private static void CheckReservedMetadata(KerberosPac pac, PacLogonInfo expected)
    {
        byte[] logon = pac.Buffers.Single(buffer => buffer.Type == 1).Data.ToArray();
        const uint first = 0x89AB_CDEF;
        const uint second = 0x0123_4567;
        const uint reserved3 = 0xFEDC_BA97;
        BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(176), first);
        BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(180), second);
        BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(212), reserved3);
        AssertLogon(KerberosPac.DecodeLogonInfo(logon), expected with { Reserved1 = (first, second), Reserved3 = reserved3 });
    }

    private static void CheckUserFlagIndices(uint flags)
    {
        int[] actual = [PacUserFlagIndex.Guest, PacUserFlagIndex.NoEncryptionAvailable, PacUserFlagIndex.LanManagerKey,
            PacUserFlagIndex.ExtraSids, PacUserFlagIndex.SubAuth, PacUserFlagIndex.MachineAccount, PacUserFlagIndex.DcNtlm2,
            PacUserFlagIndex.ResourceGroupIds, PacUserFlagIndex.ProfilePath, PacUserFlagIndex.Ntlm2NtChallengeResponse,
            PacUserFlagIndex.Lm2LmChallengeResponse, PacUserFlagIndex.AuthLmChallengeResponseKeyNtChallengeResponse];
        if (!actual.SequenceEqual([31, 30, 28, 26, 25, 24, 23, 22, 21, 20, 19, 18]))
            throw new InvalidOperationException("Unexpected pinned PAC user flag indices.");
        Equal(true, new KerberosFlags(flags).IsSet(PacUserFlagIndex.ExtraSids));
        Equal(false, new KerberosFlags(flags).IsSet(PacUserFlagIndex.ResourceGroupIds));
    }

    private static void AssertLogon(PacLogonInfo actual, PacLogonInfo expected)
    {
        Equal(expected, actual with { Groups = expected.Groups, ExtraSids = expected.ExtraSids, ResourceGroups = expected.ResourceGroups });
        if (!actual.Groups.SequenceEqual(expected.Groups) || !actual.ExtraSids.SequenceEqual(expected.ExtraSids) ||
            !actual.ResourceGroups.SequenceEqual(expected.ResourceGroups))
            throw new InvalidOperationException($"Unexpected PAC membership records for {actual.LogonDomainName}.");
    }

    private static PacGroup[] Groups(params uint[] ids) => ids.Select(id => new PacGroup(id, 7)).ToArray();

    private static PacExtraSid[] ResourceSids(string domain, params uint[] ids)
        => ids.Select(id => new PacExtraSid($"{domain}-{id}", ResourceGroup)).ToArray();

    private static void CheckSignatures(KerberosPac pac)
    {
        ReadOnlySpan<byte> server = pac.Buffers.Single(buffer => buffer.Type == 6).Data.Span;
        ReadOnlySpan<byte> kdc = pac.Buffers.Single(buffer => buffer.Type == 7).Data.Span;
        var serverSignature = KerberosPac.DecodeSignatureData(server);
        Equal((uint)KerberosIana.ChecksumType.HMAC_SHA1_96_AES256, serverSignature.SignatureType);
        Equal("1E251D98D552BE7DF384F550", Convert.ToHexString(serverSignature.Signature.Span));
        Equal((ushort)0, serverSignature.RodcIdentifier);
        Equal("10000000000000000000000000000000", Convert.ToHexString(serverSignature.ZeroedBuffer.Span));

        var kdcSignature = KerberosPac.DecodeSignatureData(kdc);
        Equal(KerberosIana.ChecksumType.KERB_CHECKSUM_HMAC_MD5_UNSIGNED, kdcSignature.SignatureType);
        Equal("340BE28B48765D0519EE9346CF53D822", Convert.ToHexString(kdcSignature.Signature.Span));
        Equal((ushort)0, kdcSignature.RodcIdentifier);
        Equal("76FFFFFF00000000000000000000000000000000", Convert.ToHexString(kdcSignature.ZeroedBuffer.Span));

        byte[] withRodc = [.. kdc, 0x34, 0x12, 0xAB];
        var rodcSignature = KerberosPac.DecodeSignatureData(withRodc);
        Equal("76FFFFFF340BE28B48765D0519EE9346CF53D8223412AB", Convert.ToHexString(withRodc));
        Array.Clear(withRodc);
        Equal((ushort)0x1234, rodcSignature.RodcIdentifier);
        Equal("340BE28B48765D0519EE9346CF53D822", Convert.ToHexString(rodcSignature.Signature.Span));
        Equal("76FFFFFF000000000000000000000000000000003412AB", Convert.ToHexString(rodcSignature.ZeroedBuffer.Span));

        byte[] unknownType = [0xFF, 0, 0, 0, 0x34, 0x12];
        var unknownSignature = KerberosPac.DecodeSignatureData(unknownType);
        Equal(255u, unknownSignature.SignatureType);
        Equal(true, unknownSignature.Signature.IsEmpty);
        Equal((ushort)0x1234, unknownSignature.RodcIdentifier);
        Equal("FF0000003412", Convert.ToHexString(unknownSignature.ZeroedBuffer.Span));
    }

    private static void CheckVerificationFailures(byte[] encoded, EncryptionKey serviceKey)
    {
        const int headerSize = 8;
        const int entrySize = 16;
        for (int index = 0; index < 5; index++)
        {
            byte[] invalid = encoded.ToArray();
            Span<byte> entry = invalid.AsSpan(headerSize + index * entrySize, entrySize);
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            if (type == 12)
                continue;
            BinaryPrimitives.WriteUInt32LittleEndian(entry, 0);
            try { KerberosPac.Decode(invalid).VerifyWithChecksumInput(serviceKey); }
            catch (FormatException exception) when (exception.Message.Contains("lacks its required", StringComparison.Ordinal))
            {
                continue;
            }
            throw new InvalidOperationException($"PAC verification accepted a missing required buffer of type {type}.");
        }

        byte[] corrupt = encoded.ToArray();
        const int serverDirectoryIndex = 3;
        int serverOffset = checked((int)BinaryPrimitives.ReadUInt64LittleEndian(
            corrupt.AsSpan(headerSize + serverDirectoryIndex * entrySize + 8)));
        corrupt[serverOffset + sizeof(int)] ^= 0xff;
        RejectBadIntegrity(corrupt, serviceKey);

        byte[] changedPadding = encoded.ToArray();
        changedPadding[668] ^= 0xff; // Gap after the client buffer.
        RejectBadIntegrity(changedPadding, serviceKey);
        RejectBadIntegrity([.. encoded, 0xA5], serviceKey);
        RejectBadIntegrity(encoded, new(serviceKey.Type, new byte[serviceKey.Value.Length]));

        static void RejectBadIntegrity(byte[] input, EncryptionKey key)
        {
            KerberosPac decoded = KerberosPac.Decode(input);
            try { decoded.VerifyWithChecksumInput(key); }
            catch (KerberosException exception) when (exception.Code == KerberosErrorCode.BadIntegrity)
            {
                CheckData("pac after failed verification", decoded, input);
                return;
            }
            throw new InvalidOperationException("PAC verification returned a checksum input without a valid service checksum.");
        }
    }

    private static void CheckClaims(Func<string, byte[]> fixture)
    {
        PacClaim str = new("ad://ext/sAMAccountName:88d5d9085ea5c0c0", PacClaimType.String, ["testuser1"]);
        PacClaim integer = new("ad://ext/msDS-SupportedE:88d5dea8f1af5f19", PacClaimType.Int64, [28L]);
        Check("pac-claims-string", str);
        Check("pac-claims-int64", integer);
        Check("pac-claims-multi-string", new PacClaim("ad://ext/otherIpPhone:88d5de9f6b4af985",
            PacClaimType.String, ["str1", "str2", "str3", "str4"]));
        Check("pac-claims-multi-uint64", new PacClaim("ad://ext/objectClass:88d5de791e7b27e6",
            PacClaimType.UInt64, [655369UL, 65543UL, 65542UL, 65536UL]));
        Check("pac-claims-mixed", integer, str);

        void Check(string name, params PacClaim[] expected)
        {
            PacClaims claims = KerberosPac.DecodeClaims(fixture(name));
            Equal(PacClaimsCompression.None, claims.Compression);
            PacClaimSource ad = claims.Sources.Single();
            Equal((ushort)1, ad.Type);
            Equal(expected.Length, ad.Claims.Count);
            for (int i = 0; i < expected.Length; i++)
            {
                PacClaim actual = ad.Claims[i];
                Equal(expected[i].Id, actual.Id);
                Equal(expected[i].Type, actual.Type);
                if (!expected[i].Values.SequenceEqual(actual.Values))
                    throw new InvalidOperationException($"Unexpected values for PAC claim {actual.Id}.");
            }
        }
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected PAC reference value {expected}, received {actual}.");
    }
}
