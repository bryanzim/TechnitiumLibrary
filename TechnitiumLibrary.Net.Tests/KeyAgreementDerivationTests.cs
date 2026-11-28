using System;
using System.Security.Cryptography;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;
using ECAgreement = TechnitiumLibrary.Security.Cryptography.ECDiffieHellman;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class KeyAgreementDerivationTests
    {
        [Fact]
        public void DeriveKeyMaterialHashesTheRawSecretOnce()
        {
            RawEcDiffieHellman alice = new RawEcDiffieHellman();
            RawEcDiffieHellman bob = new RawEcDiffieHellman();
            byte[] bobPublic = bob.GetPublicKey();
            byte[] alicePublic = alice.GetPublicKey();
            byte[] rawSecret = alice.RawSecret(bobPublic);

            Assert.Equal(32, rawSecret.Length);
            Assert.Equal(rawSecret, bob.RawSecret(alicePublic));
            Assert.Equal(SHA256.HashData(rawSecret), alice.DeriveKeyMaterial(bobPublic));
            Assert.Equal(alice.DeriveKeyMaterial(bobPublic), bob.DeriveKeyMaterial(alicePublic));
        }

        [Fact]
        public void TwoDiffieHellmanPeersAgreeOnASingleHashOfTheRawSecret()
        {
            RawModpDiffieHellman alice = new RawModpDiffieHellman();
            RawModpDiffieHellman bob = new RawModpDiffieHellman();
            byte[] bobPublic = bob.GetPublicKey();
            byte[] alicePublic = alice.GetPublicKey();
            byte[] rawSecret = alice.RawSecret(bobPublic);

            Assert.Equal(256, rawSecret.Length);
            Assert.Equal(rawSecret, bob.RawSecret(alicePublic));
            Assert.Equal(SHA256.HashData(rawSecret), alice.DeriveKeyMaterial(bobPublic));
            Assert.Equal(alice.DeriveKeyMaterial(bobPublic), bob.DeriveKeyMaterial(alicePublic));
        }

        [Fact]
        public void HmacModeRejectsANullKeyAndAppliesHmacOnce()
        {
            RawEcDiffieHellman alice = new RawEcDiffieHellman(KeyAgreementKeyDerivationFunction.Hmac);
            RawEcDiffieHellman bob = new RawEcDiffieHellman(KeyAgreementKeyDerivationFunction.Hmac);
            byte[] bobPublic = bob.GetPublicKey();

            ArgumentNullException missingKey = Assert.Throws<ArgumentNullException>(() => alice.DeriveKeyMaterial(bobPublic));
            Assert.Equal("HmacKey", missingKey.ParamName);

            byte[] hmacKey = new byte[] { 9, 8, 7, 6 };
            alice.HmacKey = hmacKey;
            bob.HmacKey = hmacKey;

            byte[] rawSecret = alice.RawSecret(bobPublic);
            Assert.Equal(HMACSHA256.HashData(hmacKey, rawSecret), alice.DeriveKeyMaterial(bobPublic));
            Assert.Equal(alice.DeriveKeyMaterial(bobPublic), bob.DeriveKeyMaterial(alice.GetPublicKey()));
        }

        sealed class RawEcDiffieHellman : ECAgreement
        {
            public RawEcDiffieHellman(KeyAgreementKeyDerivationFunction function = KeyAgreementKeyDerivationFunction.Hash)
                : base(256, function, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            { }

            public byte[] RawSecret(byte[] otherPartyPublicKey)
            {
                return ComputeKey(otherPartyPublicKey);
            }
        }

        sealed class RawModpDiffieHellman : DiffieHellman
        {
            public RawModpDiffieHellman()
                : base(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            { }

            public byte[] RawSecret(byte[] otherPartyPublicKey)
            {
                return ComputeKey(otherPartyPublicKey);
            }
        }
    }
}
