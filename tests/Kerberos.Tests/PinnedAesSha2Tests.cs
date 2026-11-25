using Smb.Kerberos;

internal static partial class PinnedCryptoTests
{
    private static void AesSha2Vectors()
    {
        CheckAesSha2(EncryptionType.Aes128CtsHmacSha256,
            baseKey: "3705d96080c17728a0e800eab6e0d23c",
            checksumKey: "b31a018a48f54776f403e9a396325dc3",
            encryptionKey: "9b197dd1e8c5609d6e67c3e37c62c72e",
            integrityKey: "9fda0e56ab2d85e1569a688696c26a6c",
            checksum: "d78367186643d67b411cba9139fc1dee",
        tests:
        [
            ("", "7e5895eaf2672435bad817f545a37148",
                "ef85fb890bb8472f4dab20394dca781d", "ad877eda39d50c870c0d5a0a8e48c718"),
            ("000102030405", "7bca285e2fd4130fb55b1a5c83bc5b24",
                "84d7f30754ed987bab0bf3506beb09cfb55402cef7e6", "877ce99e247e52d16ed4421dfdf8976c"),
            ("000102030405060708090a0b0c0d0e0f", "56ab21713ff62c0a1457200f6fa9948f",
                "3517d640f50ddc8ad3628722b3569d2ae07493fa8263254080ea65c1008e8fc2", "95fb4852e7d83e1e7c48c37eebe6b0d3"),
            ("000102030405060708090a0b0c0d0e0f1011121314", "a7a4e29a4728ce10664fb64e49ad3fac",
                "720f73b18d9859cd6ccb4346115cd336c70f58edc0c4437c5573544c31c813bce1e6d072c1", "86b39a413c2f92ca9b8334a287ffcbfc")
        ]);

        CheckAesSha2(EncryptionType.Aes256CtsHmacSha384,
            baseKey: "6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52",
            checksumKey: "ef5718be86cc84963d8bbb5031e9f5c4ba41f28faf69e73d",
            encryptionKey: "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49",
            integrityKey: "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f",
            checksum: "45ee791567eefca37f4ac1e0222de80d43c3bfa06699672a",
        tests:
        [
            ("", "f764e9fa15c276478b2c7d0c4e5f58e4",
                "41f53fa5bfe7026d91faf9be959195a0", "58707273a96a40f0a01960621ac612748b9bbfbe7eb4ce3c"),
            ("000102030405", "b80d3251c1f6471494256ffe712d0b9a",
                "4ed7b37c2bcac8f74f23c1cf07e62bc7b75fb3f637b9", "f559c7f664f69eab7b6092237526ea0d1f61cb20d69d10f2"),
            ("000102030405060708090a0b0c0d0e0f", "53bf8a0d105265d4e276428624ce5e63",
                "bc47ffec7998eb91e8115cf8d19dac4bbbe2e163e87dd37f49beca92027764f6", "8cf51f14d798c2273f35df574d1f932e40c4ff255b36a266"),
            ("000102030405060708090a0b0c0d0e0f1011121314", "763e65367e864f02f55153c7e3b58af1",
                "40013e2df58e8751957d2878bcd2d6fe101ccfd556cb1eae79db3c3ee86429f2b2a602ac86", "fef6ecb647d6295fae077a1feb517508d2c16b4192e01f62")
        ]);
    }

    private static void CheckAesSha2(EncryptionType type, string baseKey, string checksumKey, string encryptionKey,
        string integrityKey, string checksum,
        (string Plaintext, string Confounder, string Encrypted, string Mac)[] tests)
    {
        const uint usage = 2;
        string name = $"RFC 8009 {type}";
        var key = new EncryptionKey(type, Convert.FromHexString(baseKey));
        EncryptionProfile profile = KerberosCryptography.GetProfile(type);

        byte[] kc = KerberosCryptography.DeriveKey(type, key.Value, KerberosCryptography.ChecksumUsage(usage));
        byte[] ke = KerberosCryptography.DeriveKey(type, key.Value, KerberosCryptography.EncryptionUsage(usage));
        byte[] ki = KerberosCryptography.DeriveKey(type, key.Value, KerberosCryptography.IntegrityUsage(usage));
        Bytes(name, "Kc", checksumKey, kc);
        Bytes(name, "Ke", encryptionKey, ke);
        Bytes(name, "Ki", integrityKey, ki);

        byte[] checksumData = Convert.FromHexString("000102030405060708090a0b0c0d0e0f1011121314");
        KerberosChecksum actualChecksum = KerberosCryptography.Checksum(checksumData, key, usage);
        Equal(name, "checksum type", profile.ChecksumType, actualChecksum.Type);
        Bytes(name, "checksum", checksum, actualChecksum.Value);
        Equal(name, "verify checksum", true, KerberosCryptography.VerifyChecksum(
            checksumData, key, usage, new(profile.ChecksumType, Convert.FromHexString(checksum))));

        for (int i = 0; i < tests.Length; i++)
        {
            var test = tests[i];
            string row = $"{name} encryption row {i + 1}";
            byte[] message = Convert.FromHexString(test.Plaintext);
            byte[] confounder = Convert.FromHexString(test.Confounder);
            byte[] encrypted = Convert.FromHexString(test.Encrypted);
            byte[] ciphertext = Convert.FromHexString(test.Encrypted + test.Mac);
            byte[] input = [.. confounder, .. message];

            var (_, rawEncryption) = KerberosCryptography.EncryptData(type, ke, input);
            Bytes(row, "AES output", encrypted, rawEncryption);
            Bytes(row, "decrypted raw output", input, KerberosCryptography.DecryptData(type, ke, encrypted));
            Bytes(row, "verified published ciphertext", message, KerberosCryptography.Decrypt(ciphertext, key, usage));
            Bytes(row, "randomized encryption round trip", message,
                KerberosCryptography.Decrypt(KerberosCryptography.Encrypt(message, key, usage), key, usage));

            var (_, actual) = KerberosCryptography.EncryptMessage(profile, message, key.Value, usage, confounder);
            Bytes(row, "integrity HMAC", test.Mac, actual.AsSpan(encrypted.Length));
            Bytes(row, "ciphertext", ciphertext, actual);
        }
    }
}
