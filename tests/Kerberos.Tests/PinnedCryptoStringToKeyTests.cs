using System.Globalization;
using System.Text;
using Smb.Kerberos;

internal static partial class PinnedCryptoTests
{
    private static void AesSha1StringToKey()
    {
        const string athenaSalt = "ATHENA.MIT.EDUraeburn";
        // The fourth salt consists of the literal bytes 12 34 56 78 78 56 34 12.
        const string binarySalt = "\u0012\u0034\u0056\u0078\u0078\u0056\u0034\u0012";
        (uint Iterations, string Phrase, string Salt, string Pbkdf2Aes128, string Aes128, string Pbkdf2Aes256, string Aes256)[] tests =
        [
            (1, "password", athenaSalt,
                "cdedb5281bb2f801565a1122b2563515", "42263c6e89f4fc28b8df68ee09799f15",
                "cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837",
                "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"),
            (2, "password", athenaSalt,
                "01dbee7f4a9e243e988b62c73cda935d", "c651bf29e2300ac27fa469d693bdda13",
                "01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86",
                "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff"),
            (1200, "password", athenaSalt,
                "5c08eb61fdf71e4e4ec3cf6ba1f5512b", "4c01cd46d632d01e6dbe230a01ed642a",
                "5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13",
                "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"),
            (5, "password", binarySalt,
                "d1daa78615f287e6a1c8b120d7062a49", "e9b23d52273747dd5c35cb55be619d8e",
                "d1daa78615f287e6a1c8b120d7062a493f98d203e6be49a6adf4fa574b6e64ee",
                "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31"),
            (1200, new string('X', 64), "pass phrase equals block size",
                "139c30c0966bc32ba55fdbf212530ac9", "59d1bb789a828b1aa54ef9c2883f69ed",
                "139c30c0966bc32ba55fdbf212530ac9c5ec59f1a452f5cc9ad940fea0598ed1",
                "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34"),
            (1200, new string('X', 65), "pass phrase exceeds block size",
                "9ccad6d468770cd51b10e6a68721be61", "cb8005dc5f90179a7f02104c0018751d",
                "9ccad6d468770cd51b10e6a68721be611a8b4d282601db3b36be9246915ec82a",
                "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b"),
            (50, "\U0001D11E", "EXAMPLE.COMpianist",
                "6b9cf26d45455a43a5b8bb276a403b39", "f149c1f2e154a73452d43e7fe62a56e5",
                "6b9cf26d45455a43a5b8bb276a403b39e7fe37a0c41e02c281ff3069e1e94f52",
                "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e")
        ];
        for (int i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            uint iterations = KerberosCryptography.ParseIterationParameters(
                KerberosCryptography.FormatIterationParameters(test.Iterations));
            Check(EncryptionType.Aes128CtsHmacSha1, test.Pbkdf2Aes128, test.Aes128);
            Check(EncryptionType.Aes256CtsHmacSha1, test.Pbkdf2Aes256, test.Aes256);

            void Check(EncryptionType type, string expectedPbkdf2, string expectedKey)
            {
                string name = $"RFC 3962 {type} string-to-key row {i + 1}";
                Equal(name, "iteration count", test.Iterations, iterations);
                Bytes(name, "PBKDF2", expectedPbkdf2,
                    KerberosCryptography.DerivePbkdf2(type, test.Phrase, test.Salt, iterations));
                EncryptionKey key = KerberosCryptography.StringToKey(type, test.Phrase, test.Salt, iterations);
                Equal(name, "key type", type, key.Type);
                Bytes(name, "key", expectedKey, key.Value);
            }
        }
    }

    private static void AesSha2StringToKey()
    {
        byte[] salt = [.. Convert.FromHexString("10df9dd783e5bc8acea1730e74355f61"), .. "ATHENA.MIT.EDUraeburn"u8];
        const string saltHex = "10df9dd783e5bc8acea1730e74355f61415448454e412e4d49542e4544557261656275726e";
        (EncryptionType Type, string SaltPrefix, string Key)[] tests =
        [
            (EncryptionType.Aes128CtsHmacSha256, "6165733132382d6374732d686d61632d7368613235362d31323800",
                "089bca48b105ea6ea77ca5d2f39dc5e7"),
            (EncryptionType.Aes256CtsHmacSha384, "6165733235362d6374732d686d61632d7368613338342d31393200",
                "45bd806dbf6a833a9cffc1c94589a222367a79bc21c413718906e9f578a78467")
        ];
        foreach (var test in tests)
        {
            string name = $"RFC 8009 {test.Type} string-to-key";
            EncryptionProfile profile = KerberosCryptography.GetProfile(test.Type);
            byte[] prefixedSalt = KerberosCryptography.Sha2Salt(profile.Name, salt);
            Bytes(name, "prefixed salt", test.SaltPrefix + saltHex, prefixedSalt);
            Bytes(name, "key", test.Key, profile.StringToKeyWithSaltBytes("password", salt, "00008000"));
            Bytes(name, "default key", test.Key, profile.StringToKeyWithSaltBytes("password", salt));
            Bytes(name, "standalone parameters", test.Key,
                KerberosCryptography.Sha2StringToKey(profile, "password", prefixedSalt, "00008000"));
            Bytes(name, "standalone iteration count", test.Key,
                KerberosCryptography.Sha2StringToKeyIter(profile, "password", prefixedSalt, 32768));
        }
    }

    private static void Des3StringToKey()
    {
        const EncryptionType type = EncryptionType.Des3CbcSha1;
        (string Salt, string Phrase, string Key)[] tests =
        [
            ("ATHENA.MIT.EDUraeburn", "password", "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e"),
            ("WHITEHOUSE.GOVdanny", "potatoe", "dfcd233dd0a43204ea6dc437fb15e061b02979c1f74f377a"),
            ("EXAMPLE.COMbuckaroo", "penny", "6d2fcdf2d6fbbc3ddcadb5da5710a23489b0d3b69d5d9d4a"),
            ("ATHENA.MIT.EDUJuri\u0161i\u0107", "\u00DF", "16d5a40e1ce3bacb61b9dce00470324c831973a7b952feb0"),
            ("EXAMPLE.COMpianist", "\U0001D11E", "85763726585dbc1cce6ec43e1f751f07f1c4cbb098f40b19")
        ];
        for (int i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            string name = $"RFC 3961 DES3 string-to-key row {i + 1}";
            EncryptionKey key = KerberosCryptography.StringToKey(type, test.Phrase, test.Salt);
            Equal(name, "key type", type, key.Type);
            Bytes(name, "key", test.Key, key.Value);
        }
    }

    private static void ProfileSaltBytes()
    {
        const string password = "pássword-value";
        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "profile-salts.txt");
        foreach (string line in File.ReadLines(path))
        {
            string[] fields = line.Split(' ');
            EncryptionType type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
            string name = $"{type} {fields[1]} salt";
            byte[] salt = fields[2] == "-" ? [] : Convert.FromHexString(fields[2]);
            string? parameters = fields[3] == "-" ? null : fields[3];
            string key = fields[4];
            EncryptionProfile profile = KerberosCryptography.GetProfile(type);
            IEncryptionType contract = profile;

            Bytes(name, "concrete profile", key, profile.StringToKeyWithSaltBytes(password, salt, parameters));
            Bytes(name, "profile interface", key, contract.StringToKeyWithSaltBytes(password, salt, parameters));
            if (fields[1] is "utf8" or "empty")
                Bytes(name, "text salt", key, contract.StringToKey(password, Encoding.UTF8.GetString(salt), parameters));
            if (type == EncryptionType.Des3CbcSha1 && fields[1] == "empty")
                Bytes(name, "text default literal", key, profile.StringToKey(password, default!));
        }
    }
}
