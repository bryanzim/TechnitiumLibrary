using System;
using System.Numerics;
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

            byte[] agreed = alice.DeriveKeyMaterial(bobPublic);
            Assert.Equal(agreed, bob.DeriveKeyMaterial(alice.GetPublicKey()));

            alice.HmacKey = new byte[] { 1, 2, 3, 4 };
            Assert.NotEqual(agreed, alice.DeriveKeyMaterial(bobPublic));
        }

        [Fact]
        public void AllZeroSharedSecretIsRejected()
        {
            InvalidSecretAgreement agreement = new InvalidSecretAgreement(new byte[32]);
            Assert.Throws<CryptoException>(() => agreement.DeriveKeyMaterial(new byte[] { 1, 2, 3 }));
        }

        [Fact]
        public void OneAndAllOnesSharedSecretsAreRejected()
        {
            Assert.Throws<CryptoException>(() => new InvalidSecretAgreement(new byte[] { 0, 1 }).DeriveKeyMaterial(new byte[] { 9 }));
            Assert.Throws<CryptoException>(() => new InvalidSecretAgreement(new byte[] { 0xFF, 0xFF }).DeriveKeyMaterial(new byte[] { 9 }));
        }

        [Fact]
        public void TranscriptBindsGroupAndBothPublicKeys()
        {
            byte[] secret = new byte[] { 2, 3, 4, 5 };
            ScriptedAgreement alice = new ScriptedAgreement(secret, Encoding.ASCII.GetBytes("pub-a"), Encoding.ASCII.GetBytes("group-14"));
            ScriptedAgreement bob = new ScriptedAgreement(secret, Encoding.ASCII.GetBytes("pub-b"), Encoding.ASCII.GetBytes("group-14"));

            byte[] agreed = alice.DeriveKeyMaterial(bob.GetPublicKey(), "dns");
            Assert.Equal(agreed, bob.DeriveKeyMaterial(alice.GetPublicKey(), "dns"));
            Assert.NotEqual(agreed, alice.DeriveKeyMaterial(Encoding.ASCII.GetBytes("pub-c"), "dns"));
            Assert.NotEqual(agreed, alice.DeriveKeyMaterial(bob.GetPublicKey(), "other"));

            ScriptedAgreement otherGroup = new ScriptedAgreement(secret, Encoding.ASCII.GetBytes("pub-a"), Encoding.ASCII.GetBytes("group-15"));
            Assert.NotEqual(agreed, otherGroup.DeriveKeyMaterial(bob.GetPublicKey(), "dns"));
        }

        [Fact]
        public void PrivateKeyIsSampledInsideTheSubgroup()
        {
            BigInteger p = new BigInteger(23);
            BigInteger q = (p - 1) / 2;
            for (int i = 0; i < 40; i++)
            {
                BigInteger privateKey = DiffieHellman.GeneratePrivateKey(p);
                Assert.True(privateKey >= BigInteger.One && privateKey <= (q - 1));
            }

            BigInteger prime = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT).P;
            BigInteger order = (prime - 1) >> 1;
            BigInteger sample = DiffieHellman.GeneratePrivateKey(prime);
            Assert.True(sample >= BigInteger.One && sample <= (order - 1));
        }

        [Fact]
        public void ComputeKeyRejectsOneAndOutOfRangeSharedSecrets()
        {
            BigInteger p = new BigInteger(23);
            Assert.Throws<CryptoException>(() => DiffieHellman.EnsureSharedSecretInRange(BigInteger.Zero, p));
            Assert.Throws<CryptoException>(() => DiffieHellman.EnsureSharedSecretInRange(BigInteger.One, p));
            Assert.Throws<CryptoException>(() => DiffieHellman.EnsureSharedSecretInRange(p - 1, p));
            Assert.Throws<CryptoException>(() => DiffieHellman.EnsureSharedSecretInRange(p, p));
            DiffieHellman.EnsureSharedSecretInRange(new BigInteger(2), p);
        }

        [Fact]
        public void EllipticCurveIdentifierIsBoundToTheNamedCurve()
        {
            using (ExposedEc p256 = new ExposedEc(256))
            using (ExposedEc p384 = new ExposedEc(384))
            {
                Assert.Equal("1.2.840.10045.3.1.7", Encoding.ASCII.GetString(p256.GroupId()));
                Assert.NotEqual(p256.GroupId(), p384.GroupId());
            }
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
                return (byte[])_secret.Clone();
            }
        }

        sealed class ScriptedAgreement : KeyAgreement
        {
            readonly byte[] _secret;
            readonly byte[] _publicKey;
            readonly byte[] _group;

            public ScriptedAgreement(byte[] secret, byte[] publicKey, byte[] group)
                : base(KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            {
                _secret = secret;
                _publicKey = publicKey;
                _group = group;
            }

            public override byte[] GetPublicKey()
            {
                return _publicKey;
            }

            protected override byte[] GetGroupIdentifier()
            {
                return _group;
            }

            protected override byte[] ComputeKey(byte[] otherPartyPublicKey)
            {
                // Caller owns and may wipe the returned buffer.
                return (byte[])_secret.Clone();
            }
        }

        sealed class ExposedEc : ECAgreement
        {
            public ExposedEc(int keySize)
                : base(keySize, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            { }

            public byte[] GroupId()
            {
                return GetGroupIdentifier();
            }
        }
    }
}
