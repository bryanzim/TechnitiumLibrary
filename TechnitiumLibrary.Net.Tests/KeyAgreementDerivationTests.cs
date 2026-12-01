using System;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;
using ECAgreement = TechnitiumLibrary.Security.Cryptography.ECDiffieHellman;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class KeyAgreementDerivationTests
    {
        [Fact]
        public void DeriveKeyMaterialUsesHkdfBoundToBothPublicKeys()
        {
            RawEcDiffieHellman alice = new RawEcDiffieHellman();
            RawEcDiffieHellman bob = new RawEcDiffieHellman();
            byte[] bobPublic = bob.GetPublicKey();
            byte[] alicePublic = alice.GetPublicKey();
            byte[] rawSecret = alice.RawSecret(bobPublic);

            Assert.Equal(32, rawSecret.Length);
            Assert.Equal(rawSecret, bob.RawSecret(alicePublic));

            byte[] aliceKey = alice.DeriveKeyMaterial(bobPublic, "test-context");
            byte[] bobKey = bob.DeriveKeyMaterial(alicePublic, "test-context");
            Assert.Equal(aliceKey, bobKey);
            Assert.NotEqual(SHA256.HashData(rawSecret), aliceKey);
            Assert.NotEqual(alice.DeriveKeyMaterial(bobPublic, "other-context"), aliceKey);
        }

        [Fact]
        public void TwoDiffieHellmanPeersAgreeOnHkdfOutput()
        {
            RawModpDiffieHellman alice = new RawModpDiffieHellman();
            RawModpDiffieHellman bob = new RawModpDiffieHellman();
            byte[] bobPublic = bob.GetPublicKey();
            byte[] alicePublic = alice.GetPublicKey();

            Assert.Equal(alice.DeriveKeyMaterial(bobPublic), bob.DeriveKeyMaterial(alicePublic));
            Assert.Equal(256, alice.RawSecret(bobPublic).Length);
        }

        [Fact]
        public void HmacModeRejectsANullKeyAndUsesItAsHkdfSalt()
        {
            RawEcDiffieHellman alice = new RawEcDiffieHellman(KeyAgreementKeyDerivationFunction.Hmac);
            RawEcDiffieHellman bob = new RawEcDiffieHellman(KeyAgreementKeyDerivationFunction.Hmac);
            byte[] bobPublic = bob.GetPublicKey();

            ArgumentNullException missingKey = Assert.Throws<ArgumentNullException>(() => alice.DeriveKeyMaterial(bobPublic));
            Assert.Equal("HmacKey", missingKey.ParamName);

            byte[] hmacKey = new byte[] { 9, 8, 7, 6 };
            alice.HmacKey = hmacKey;
            bob.HmacKey = hmacKey;

            Assert.Equal(alice.DeriveKeyMaterial(bobPublic), bob.DeriveKeyMaterial(alice.GetPublicKey()));
        }

        [Fact]
        public void AllZeroSharedSecretIsRejected()
        {
            InvalidSecretAgreement agreement = new InvalidSecretAgreement(new byte[32]);
            Assert.Throws<CryptoException>(() => agreement.DeriveKeyMaterial(new byte[] { 1, 2, 3 }));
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

        sealed class InvalidSecretAgreement : KeyAgreement
        {
            readonly byte[] _secret;

            public InvalidSecretAgreement(byte[] secret)
                : base(KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            {
                _secret = secret;
            }

            public override byte[] GetPublicKey()
            {
                return Encoding.ASCII.GetBytes("local-public");
            }

            protected override byte[] ComputeKey(byte[] otherPartyPublicKey)
            {
                return _secret;
            }
        }
    }
}
