using Smb.Kerberos;

public static partial class PinnedCryptoTests
{
    [Fact]
    public static void Des3DeriveRandomAndKey()
    {
        const EncryptionType type = EncryptionType.Des3CbcSha1;
        IEncryptionType profile = KerberosCryptography.GetProfile(type);
        (string BaseKey, string Usage, string Random, string Key)[] tests =
        [
            ("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92", "0000000155",
                "935079d14490a75c3093c4a6e8c3b049c71e6ee705", "925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd"),
            ("5e13d31c70ef765746578531cb51c15bf11ca82c97cee9f2", "00000001aa",
                "9f58e5a047d894101c469845d67ae3c5249ed812f2", "9e58e5a146d9942a101c469845d67a20e3c4259ed913f207"),
            ("98e6fd8a04a4b6859b75a176540b9752bad3ecd610a252bc", "0000000155",
                "12fff90c773f956d13fc2ca0d0840349dbd39908eb", "13fef80d763e94ec6d13fd2ca1d085070249dad39808eabf"),
            ("622aec25a2fe2cad7094680b7c64940280084c1a7cec92b5", "00000001aa",
                "f8debf05b097e7dc0603686aca35d91fd9a5516a70", "f8dfbf04b097e6d9dc0702686bcb3489d91fd9a4516b703e"),
            ("d3f8298ccb166438dcb9b93ee5a7629286a491f838f802fb", "6b65726265726f73",
                "2270db565d2a3d64cfbfdc5305d4f778a6de42d9da", "2370da575d2a3da864cebfdc5204d56df779a7df43d9da43"),
            ("c1081649ada74362e6a1459d01dfd30d67c2234c940704da", "0000000155",
                "348056ec98fcc517171d2b4d7a9493af482d999175", "348057ec98fdc48016161c2a4c7a943e92ae492c989175f7"),
            ("5d154af238f46713155719d55e2f1f790dd661f279a7917c", "00000001aa",
                "a8818bc367dadacbe9a6c84627fb60c294b01215e5", "a8808ac267dada3dcbe9a7c84626fbc761c294b01315e5c1"),
            ("798562e049852f57dc8c343ba17f2ca1d97394efc8adc443", "0000000155",
                "c813f88b3be2b2f75424ce9175fbc8483b88c8713a", "c813f88a3be3b334f75425ce9175fbe3c8493b89c8703b49"),
            ("26dce334b545292f2feab9a8701a89a4b99eb9942cecd016", "00000001aa",
                "f58efc6f83f93e55e695fd252cf8fe59f7d5ba37ec", "f48ffd6e83f83e7354e694fd252cf83bfe58f7d5ba37ec5d"),
        ];
        for (var i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            var name = $"RFC 3961 DES3 derivation row {i + 1}";
            var key = Convert.FromHexString(test.BaseKey);
            var usage = Convert.FromHexString(test.Usage);
            Bytes(name, "DR", test.Random, KerberosCryptography.DeriveRandom(type, key, usage));
            Bytes(name, "DK", test.Key, KerberosCryptography.DeriveKey(type, key, usage));
            Bytes(name, "standalone DR", test.Random, KerberosCryptography.DeriveRfc3961Random(profile, key, usage));
            Bytes(name, "standalone DK", test.Key, KerberosCryptography.DeriveRfc3961Key(profile, key, usage));
        }
    }

    [Fact]
    public static void Des3WeakKeys()
    {
        (string Key, byte LastByte)[] tests =
        [
            ("0101010101010101", 0xf1),
            ("fefefefefefefefe", 0x0e),
            ("e0e0e0e0f1f1f1f1", 0x01),
            ("1f1f1f1f0e0e0e0e", 0xfe),
            ("011f011f010e010e", 0xfe),
            ("1f011f010e010e01", 0xf1),
            ("01e001e001f101f1", 0x01),
            ("e001e001f101f101", 0xf1),
            ("01fe01fe01fe01fe", 0x0e),
            ("fe01fe01fe01fe01", 0xf1),
            ("1fe01fe00ef10ef1", 0x01),
            ("e01fe01ff10ef10e", 0xfe),
            ("1ffe1ffe0efe0efe", 0x0e),
            ("fe1ffe1ffe0efe0e", 0xfe),
            ("e0fee0fef1fef1fe", 0x0e),
            ("fe2ffee0fef1fef1", 0xf1), // Non-weak control
        ];
        for (var i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            var subkey = Convert.FromHexString(test.Key);
            // Reverse the DES seed expansion so RandomToKey receives this exact subkey before correction.
            var seed = new byte[21];
            for (var j = 0; j < 7; j++)
            {
                var value = (byte)((subkey[j] & 0xfe) | ((subkey[7] >> (j + 1)) & 1));
                seed[j] = seed[j + 7] = seed[j + 14] = value;
            }

            subkey[7] = test.LastByte;
            var name = $"RFC 3961 DES3 weak-key correction row {i + 1}";
            Bytes(name, "corrected key", [.. subkey, .. subkey, .. subkey],
                KerberosCryptography.RandomToKey(EncryptionType.Des3CbcSha1, seed));
        }
    }

    [Fact]
    public static void Rfc3961StandaloneIntegrity()
    {
        const string name = "RFC 3961 standalone integrity";
        IEncryptionType profile = KerberosCryptography.GetProfile(EncryptionType.Des3CbcSha1);
        var key = Convert.FromHexString("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92");
        var tag = Convert.FromHexString("71a68cbe1b0b41fe14ce4e855e890b56095e0789");
        Equal(name, "arbitrary prefix and unpadded plaintext", true,
            KerberosCryptography.VerifyRfc3961Integrity(profile, key, [0xff, .. tag], "test"u8, 1));
        Equal(name, "tag only", true,
            KerberosCryptography.VerifyRfc3961Integrity(profile, key, tag, "test"u8, 1));
        Equal(name, "wrong plaintext", false,
            KerberosCryptography.VerifyRfc3961Integrity(profile, key, tag, "TEST"u8, 1));
        Equal(name, "invalid key", false,
            KerberosCryptography.VerifyRfc3961Integrity(profile, key.AsSpan(1), tag, "test"u8, 1));
        Equal(name, "truncated tag", false,
            KerberosCryptography.VerifyRfc3961Integrity(profile, key, tag.AsSpan(1), "test"u8, 1));
    }

    [Fact]
    public static void NFold()
    {
        (int OutputBits, byte[] Input, string Folded)[] tests =
        [
            (64, "012345"u8.ToArray(), "be072631276b1955"),
            (56, "password"u8.ToArray(), "78a07b6caf85fa"),
            (64, "Rough Consensus, and Running Code"u8.ToArray(), "bb6ed30870b7f0e0"),
            (168, "password"u8.ToArray(), "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"),
            (192, "MASSACHVSETTS INSTITVTE OF TECHNOLOGY"u8.ToArray(), "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"),
            (168, "Q"u8.ToArray(), "518a54a215a8452a518a54a215a8452a518a54a215"),
            (168, "ba"u8.ToArray(), "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
        ];
        for (var i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            var name = $"RFC 3961 n-fold row {i + 1}, {test.OutputBits} bits";
            Bytes(name, "byte-count output", test.Folded, KerberosCryptography.NFold(test.Input, test.OutputBits / 8));
            Bytes(name, "bit-count output", test.Folded, KerberosCryptography.NFoldBits(test.Input, test.OutputBits));
        }

        // Pinned gokrb5 outputs for a binary input and non-byte-aligned requests.
        byte[] input = [0x00, 0xff, 0x80];
        for (var bits = 1; bits < 8; bits++)
            Bytes($"gokrb5 n-fold, {bits} bits", "bit-count output", [], KerberosCryptography.NFoldBits(input, bits));

        (int OutputBits, string Folded)[] bitTests =
        [
            (8, "80"), (9, "c3"), (15, "c3"), (16, "8202"), (17, "4ab5"),
            (24, "00ff80"), (25, "ffffff"), (31, "ffffff"),
        ];
        foreach (var (bits, folded) in bitTests)
            Bytes($"gokrb5 n-fold, {bits} bits", "bit-count output", folded, KerberosCryptography.NFoldBits(input, bits));
    }
}
