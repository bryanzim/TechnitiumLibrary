using System;
using System.IO;
using System.Numerics;
using System.Text;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DiffieHellmanParameterTests
    {
        [Fact]
        public void CustomGroupRejectsATinyModulus()
        {
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(16, new BigInteger(23), new BigInteger(5), new BigInteger(6)));
        }

        [Fact]
        public void DiffieHellmanRejectsATinyPeerModulus()
        {
            Assert.Throws<CryptoException>(() =>
            {
                DiffieHellmanPublicKey publicKey = new DiffieHellmanPublicKey(16, new BigInteger(23), new BigInteger(5), new BigInteger(6));
                return new DiffieHellman(publicKey, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            });
        }

        [Fact]
        public void EncodedCustomGroupRejectsATinyModulus()
        {
            byte[] publicKey = EncodeCustomPublicKey(16, new BigInteger(23), new BigInteger(5), new BigInteger(6));

            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(publicKey));
        }

        [Fact]
        public void CustomGroupRejectsAnEvenModulus()
        {
            BigInteger evenModulus = UnsignedOddModulus(2048);
            evenModulus -= 1;

            Assert.True(evenModulus.IsEven);
            Assert.True(evenModulus.GetBitLength() >= 2048);
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(2048, evenModulus, new BigInteger(2), new BigInteger(3)));
        }

        [Fact]
        public void CustomGroupRejectsACompositeModulus()
        {
            BigInteger composite = UnsignedOddModulus(2048);

            Assert.Equal(2048, composite.GetBitLength());
            Assert.False(composite.IsEven);
            Assert.Equal(BigInteger.Zero, composite % 3);

            CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(2048, composite, new BigInteger(2), new BigInteger(4)));
            Assert.Contains("safe prime", error.Message);
        }

        [Fact]
        public void EncodedCustomGroupRejectsACompositeModulus()
        {
            byte[] publicKey = EncodeCustomPublicKey(2048, UnsignedOddModulus(2048), new BigInteger(2), new BigInteger(4));

            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(publicKey));
        }

        [Theory]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, 2048)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT, 3072)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT, 4096)]
        public void NamedGroupsStillAcceptAPublicValue(DiffieHellmanGroupType group, int keySize)
        {
            // 4 is a square, so it lies in the subgroup of order (p-1)/2.
            DiffieHellmanGroup parameters = DiffieHellmanGroup.GetGroup(group);
            DiffieHellmanPublicKey publicKey = new DiffieHellmanPublicKey(group, new BigInteger(4));

            Assert.Equal(group, publicKey.Group);
            Assert.Equal(keySize, publicKey.KeySize);
            Assert.Equal(parameters.P, publicKey.P);
            Assert.Equal(parameters.G, publicKey.G);
        }

        [Fact]
        public void NamedGroupPublicKeyRoundTripsModulusAndGenerator()
        {
            DiffieHellmanGroupType group = DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT;
            DiffieHellmanGroup parameters = DiffieHellmanGroup.GetGroup(group);
            DiffieHellmanPublicKey created = new DiffieHellmanPublicKey(group, new BigInteger(4));
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(created.PublicKey());

            Assert.Equal(parameters.P, created.P);
            Assert.Equal(parameters.G, created.G);
            Assert.Equal(created.P, parsed.P);
            Assert.Equal(created.G, parsed.G);
            Assert.Equal(created.X, parsed.X);
        }

        [Fact]
        public void CustomGroupRejectsAModulusLongerThanTheKeySize()
        {
            BigInteger wide = UnsignedOddModulus(3072);

            Assert.Equal(3072, wide.GetBitLength());
            CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(2048, wide, new BigInteger(2), new BigInteger(4)));
            Assert.Contains("key size", error.Message);
        }

        [Fact]
        public void CustomGroupRejectsAModulusAboveTheHardCap()
        {
            int bits = DiffieHellmanPublicKey.MaxCustomModulusBits + 8;
            BigInteger wide = UnsignedOddModulus(bits);

            CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(bits, wide, new BigInteger(2), new BigInteger(4)));
            Assert.Contains(DiffieHellmanPublicKey.MaxCustomModulusBits.ToString(), error.Message);
        }

        [Fact]
        public void EncodedCustomGroupRejectsAModulusLongerThanTheKeySize()
        {
            byte[] publicKey = EncodeCustomPublicKey(2048, UnsignedOddModulus(3072), new BigInteger(2), new BigInteger(4));

            CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(publicKey));
            Assert.Contains("key size", error.Message);
        }

        [Fact]
        public void SharedSecretIsEncodedAtTheModulusWidth()
        {
            DiffieHellmanGroup group = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);
            BigInteger p = group.P;
            BigInteger g = group.G;
            int modulusWidth = (int)((p.GetBitLength() + 7) / 8);
            int keySize = (p.ToByteArray().Length << 3) + 32;

            Assert.True(p.GetBitLength() <= keySize);
            Assert.NotEqual(keySize / 8, modulusWidth);

            DiffieHellmanPublicKey material = new DiffieHellmanPublicKey(keySize, p, g, new BigInteger(4));
            RawCustomDiffieHellman alice = new RawCustomDiffieHellman(material);
            byte[] secret = alice.RawSecret(material.PublicKey());

            Assert.Equal(modulusWidth, secret.Length);
            Assert.Equal(256, secret.Length);
        }

        [Fact]
        public void NamedGroupAgreementStillConstructs()
        {
            DiffieHellman agreement = new DiffieHellman(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);

            Assert.Equal(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, agreement.Group);
            Assert.Equal(2048, agreement.KeySize);
            Assert.False(agreement.P.IsEven);
            Assert.True(agreement.P.GetBitLength() >= 2048);
        }

        sealed class RawCustomDiffieHellman : DiffieHellman
        {
            public RawCustomDiffieHellman(DiffieHellmanPublicKey publicKey)
                : base(publicKey, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256)
            { }

            public byte[] RawSecret(byte[] otherPartyPublicKey)
            {
                return ComputeKey(otherPartyPublicKey);
            }
        }

        static BigInteger UnsignedOddModulus(int bits)
        {
            byte[] bigEndian = new byte[bits / 8];
            bigEndian[0] = 0x80;
            bigEndian[bigEndian.Length - 1] = 0x01;
            return new BigInteger(bigEndian, isUnsigned: true, isBigEndian: true);
        }

        static byte[] EncodeCustomPublicKey(int keySize, BigInteger p, BigInteger g, BigInteger x)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                BinaryWriter writer = new BinaryWriter(stream);
                writer.Write(Encoding.ASCII.GetBytes("DH"));
                writer.Write((byte)3);
                writer.Write((byte)DiffieHellmanGroupType.None);
                writer.Write(keySize);
                writer.WriteBuffer(p.ToByteArray());
                writer.WriteBuffer(g.ToByteArray());
                writer.WriteBuffer(x.ToByteArray());
                writer.Flush();
                return stream.ToArray();
            }
        }
    }
}
