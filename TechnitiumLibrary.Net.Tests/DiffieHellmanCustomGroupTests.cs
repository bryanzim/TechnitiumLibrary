using System;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DiffieHellmanCustomGroupTests
    {
        // RFC 7919 ffdhe2048: a 2048-bit safe prime that is not one of the built-in RFC 3526 groups.
        const string Ffdhe2048Hex =
            "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF";

        static BigInteger Ffdhe2048()
        {
            return BigInteger.Parse("0" + Ffdhe2048Hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        [Theory]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, 2080)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT, 3072)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT, 4096)]
        public void WireCustomEncodingOfABuiltInGroupIsRecognizedWithoutPrimalityTests(DiffieHellmanGroupType group, int claimedKeySize)
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(group);
            byte[] wire = EncodeCustomPublicKey(claimedKeySize, builtIn.P, builtIn.G, new BigInteger(4));

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(wire);

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(group, parsed.Group);
            Assert.Equal(builtIn.KeySize, parsed.KeySize);
            Assert.Equal(builtIn.P, parsed.P);
            Assert.Equal(builtIn.G, parsed.G);
        }

        [Fact]
        public void WireCustomEncodingOfABuiltInGroupIsRecognizedWhenValidationIsDeferred()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);
            byte[] wire = EncodeCustomPublicKey(2048, builtIn.P, builtIn.G, new BigInteger(4));

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(wire, validateCustomModulus: false);

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, parsed.Group);
            Assert.True(parsed.CustomModulusValidated);
        }

        [Theory]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT)]
        public void ConstructorRecognizesKnownGroupPrimeAndSkipsPrimalityTests(DiffieHellmanGroupType group)
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(group);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(builtIn.KeySize, builtIn.P, builtIn.G, new BigInteger(4));

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(group, key.Group);
            Assert.Equal(builtIn.KeySize, key.KeySize);
        }

        [Fact]
        public void RecognizedBuiltInKeySerializesInTheCompactNamedForm()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(2048, builtIn.P, builtIn.G, new BigInteger(4));
            DiffieHellmanPublicKey named = new DiffieHellmanPublicKey(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, new BigInteger(4));

            Assert.Equal(named.PublicKey(), key.PublicKey());
        }

        [Fact]
        public void KnownGroupLookupRejectsNearMissesAndNonDefaultGenerators()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);

            Assert.True(DiffieHellmanGroup.TryGetBuiltInGroup(builtIn.P, builtIn.G, out DiffieHellmanGroup match));
            Assert.Equal(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, match.Group);

            Assert.False(DiffieHellmanGroup.TryGetBuiltInGroup(builtIn.P, new BigInteger(3), out _));
            Assert.False(DiffieHellmanGroup.TryGetBuiltInGroup(builtIn.P + 2, builtIn.G, out _));
            Assert.False(DiffieHellmanGroup.TryGetBuiltInGroup(builtIn.P - 2, builtIn.G, out _));
            Assert.False(DiffieHellmanGroup.TryGetBuiltInGroup(new BigInteger(23), new BigInteger(5), out _));
        }

        [Fact]
        public void BuiltInEquivalentKeyUsesTheTrustedGroupInDiffieHellman()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(2048, builtIn.P, builtIn.G, new BigInteger(4));

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellman agreement = new DiffieHellman(key, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            byte[] publicKey = agreement.GetPublicKey();

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, agreement.Group);
            Assert.Equal(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, new DiffieHellmanPublicKey(publicKey).Group);
        }

        [Fact]
        public void ComputeKeyAcceptsACustomEncodingOfTheLocalBuiltInGroup()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);
            DiffieHellman local = new DiffieHellman(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            byte[] wire = EncodeCustomPublicKey(2080, builtIn.P, builtIn.G, new BigInteger(4));

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            byte[] material = local.DeriveKeyMaterial(wire);

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.NotEmpty(material);
        }

        [Fact]
        public void ComputeKeyStillRejectsAnUnrelatedCustomGroupWithoutPrimalityTests()
        {
            DiffieHellman local = new DiffieHellman(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            byte[] wire = EncodeCustomPublicKey(2048, Ffdhe2048(), new BigInteger(2), new BigInteger(4));

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => local.DeriveKeyMaterial(wire));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
        }

        [Fact]
        public void CustomSafePrimeIsValidatedOnceAndNotAgainByDiffieHellman()
        {
            BigInteger p = Ffdhe2048();

            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(2048, p, new BigInteger(2), new BigInteger(4));
            int afterKey = DiffieHellmanPublicKey.PrimalityTestCount;

            Assert.True(afterKey > 0);
            Assert.Equal(DiffieHellmanGroupType.None, key.Group);
            Assert.True(key.CustomModulusValidated);

            DiffieHellman alice = new DiffieHellman(key, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            Assert.Equal(afterKey, DiffieHellmanPublicKey.PrimalityTestCount);

            byte[] alicePublic = alice.GetPublicKey();
            Assert.Equal(afterKey, DiffieHellmanPublicKey.PrimalityTestCount);

            // The serialized key still round-trips for a peer, which validates it once on parse.
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(alicePublic);
            Assert.Equal(p, parsed.P);
            Assert.Equal(DiffieHellmanGroupType.None, parsed.Group);
        }

        [Fact]
        public void ComputeKeyWithoutCustomValidationStillWorksForACustomGroup()
        {
            BigInteger p = Ffdhe2048();
            DiffieHellmanPublicKey seed = new DiffieHellmanPublicKey(2048, p, new BigInteger(2), new BigInteger(4));
            DiffieHellman alice = new DiffieHellman(seed, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            DiffieHellman bob = new DiffieHellman(seed, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            byte[] aliceKey = alice.DeriveKeyMaterial(bob.GetPublicKey());
            byte[] bobKey = bob.DeriveKeyMaterial(alice.GetPublicKey());

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(aliceKey, bobKey);
        }

        [Fact]
        public void WireCustomGroupAboveTheLowerCapIsRejectedBeforePrimalityTests()
        {
            Assert.Equal(4096, DiffieHellmanPublicKey.MaxCustomModulusBits);

            foreach (int bits in new[] { 4104, 6144, 8192 })
            {
                byte[] wire = EncodeCustomPublicKey(bits, UnsignedOddModulus(bits), new BigInteger(2), new BigInteger(4));

                DiffieHellmanPublicKey.PrimalityTestCount = 0;
                CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));

                Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
                Assert.Contains("4096", error.Message);
            }
        }

        [Fact]
        public void WireCustomGroupAboveTheLowerCapIsRejectedWhenValidationIsDeferred()
        {
            byte[] wire = EncodeCustomPublicKey(8192, UnsignedOddModulus(8192), new BigInteger(2), new BigInteger(4));

            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire, validateCustomModulus: false));
        }

        [Fact]
        public void ConstructedCustomGroupAboveTheLowerCapIsRejected()
        {
            BigInteger wide = UnsignedOddModulus(8192);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(8192, wide, new BigInteger(2), new BigInteger(4)));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
        }

        [Theory]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, 2048)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT, 3072)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT, 4096)]
        public void BuiltInPrimeWithNonDefaultSubgroupGeneratorSkipsPrimalityTests(DiffieHellmanGroupType group, int keySize)
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(group);
            byte[] wire = EncodeCustomPublicKey(keySize, builtIn.P, new BigInteger(4), new BigInteger(4));

            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(wire);

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(0, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);
            Assert.Equal(builtIn.P, parsed.P);
            Assert.Equal(new BigInteger(4), parsed.G);
            Assert.True(parsed.CustomModulusValidated);

            // Quick even on a cold JIT: full Miller-Rabin on these sizes takes far longer than this bound.
            new DiffieHellmanPublicKey(wire);
            System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < 5; i++)
                new DiffieHellmanPublicKey(wire);
            watch.Stop();

            Assert.True(watch.ElapsedMilliseconds < 1000, "5 parses took " + watch.ElapsedMilliseconds + "ms");
        }

        [Fact]
        public void BuiltInPrimeWithNonDefaultGeneratorIsAcceptedByTheConstructorWithoutPrimalityTests()
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(2048, builtIn.P, new BigInteger(4), new BigInteger(4));

            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(new BigInteger(4), key.G);
            Assert.Equal(DiffieHellmanGroupType.None, key.Group);
        }

        [Theory]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT)]
        [InlineData(DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT)]
        public void BuiltInPrimeWithGeneratorOutsideThePrimeOrderSubgroupIsRejected(DiffieHellmanGroupType group)
        {
            DiffieHellmanGroup builtIn = DiffieHellmanGroup.GetGroup(group);
            BigInteger q = (builtIn.P - 1) >> 1;

            // Shape rejects trivial g; find a g in 2..p-2 that is outside the order-q subgroup (quadratic non-residue).
            BigInteger badG = BigInteger.Zero;
            for (BigInteger candidate = 3; candidate < 4096; candidate += 2)
            {
                if (BigInteger.ModPow(candidate, q, builtIn.P) != BigInteger.One)
                {
                    badG = candidate;
                    break;
                }
            }

            Assert.NotEqual(BigInteger.Zero, badG);

            foreach (BigInteger g in new[] { badG, builtIn.P - 1, BigInteger.One, BigInteger.Zero, builtIn.P })
            {
                byte[] wire = EncodeCustomPublicKey(builtIn.KeySize, builtIn.P, g, new BigInteger(4));

                DiffieHellmanPublicKey.PrimalityTestCount = 0;
                Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));
                Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            }
        }

        [Fact]
        public void ValidatedCustomGroupIsCachedSoRepeatParsesSkipPrimalityTests()
        {
            BigInteger p = Ffdhe2048();
            byte[] wire = EncodeCustomPublicKey(2048, p, new BigInteger(2), new BigInteger(4));

            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            new DiffieHellmanPublicKey(wire);
            Assert.True(DiffieHellmanPublicKey.PrimalityTestCount > 0);
            Assert.Equal(1, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            DiffieHellmanPublicKey again = new DiffieHellmanPublicKey(wire);
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.True(again.CustomModulusValidated);

            // A different generator of the same modulus reuses the P-keyed safe-prime cache; only the cheap subgroup check runs.
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            new DiffieHellmanPublicKey(EncodeCustomPublicKey(2048, p, new BigInteger(4), new BigInteger(4)));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(1, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);
        }

        [Fact]
        public void FailedCustomGroupValidationIsCachedAsRejectedSoRepeatParsesSkipPrimalityTests()
        {
            // Odd 2048-bit modulus that is not a safe prime.
            BigInteger bad = UnsignedOddModulus(2048);
            byte[] wire = EncodeCustomPublicKey(2048, bad, new BigInteger(2), new BigInteger(4));

            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));
            Assert.Equal(0, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);
            Assert.Equal(1, DiffieHellmanPublicKey.RejectedCustomModulusCacheCount);

            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            Assert.Equal(0, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);
            Assert.Equal(1, DiffieHellmanPublicKey.RejectedCustomModulusCacheCount);

            // A different generator on the same rejected modulus must not re-run Miller-Rabin either.
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(EncodeCustomPublicKey(2048, bad, new BigInteger(4), new BigInteger(4))));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
        }

        [Fact]
        public void ValidatedSafePrimeCacheIsKeyedByModulusOnly()
        {
            BigInteger p = Ffdhe2048();
            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();

            // Many generators of one safe prime share one cache entry.
            for (int i = 0; i < 16; i++)
            {
                BigInteger g = BigInteger.ModPow(new BigInteger(i + 2), 2, p);
                DiffieHellmanPublicKey.PrimalityTestCount = 0;
                new DiffieHellmanPublicKey(2048, p, g, new BigInteger(4));
                if (i == 0)
                    Assert.True(DiffieHellmanPublicKey.PrimalityTestCount > 0);
                else
                    Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
            }

            Assert.Equal(1, DiffieHellmanPublicKey.ValidatedCustomGroupCacheCount);
        }

        [Fact]
        public void OutOfRangePublicValueIsRejectedBeforePrimalityTests()
        {
            BigInteger p = Ffdhe2048();
            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            DiffieHellmanPublicKey.PrimalityTestCount = 0;

            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(2048, p, new BigInteger(2), BigInteger.One));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);

            byte[] wire = EncodeCustomPublicKey(2048, p, new BigInteger(2), p - 1);
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));
            Assert.Equal(0, DiffieHellmanPublicKey.PrimalityTestCount);
        }

        [Fact]
        public void CompositeSophieGermainCandidateIsRejectedWithoutFullRoundsOnP()
        {
            // Odd 2048-bit p with q=(p-1)/2 failing the cheap base-2 round; must not spend 32 rounds on p.
            BigInteger bad = UnsignedOddModulus(2048);
            byte[] wire = EncodeCustomPublicKey(2048, bad, new BigInteger(2), new BigInteger(4));

            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();
            DiffieHellmanPublicKey.PrimalityTestCount = 0;
            Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(wire));

            // Quick reject of q is a single primality entry; full IsProbablePrime(p) would add another 1+.
            Assert.True(DiffieHellmanPublicKey.PrimalityTestCount <= 2, "PrimalityTestCount=" + DiffieHellmanPublicKey.PrimalityTestCount);
        }

        [Fact]
        public void SieveFailingCustomGroupsDoNotConsumePrimalityBudget()
        {
            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();

            for (int i = 0; i < DiffieHellmanPublicKey.MaxCustomGroupPrimalityChecksPerSecond + 4; i++)
            {
                BigInteger bad = UnsignedOddModulus(2048) + (i * 2);
                if (bad.IsEven)
                    bad += 1;

                CryptoException error = Assert.Throws<CryptoException>(() => new DiffieHellmanPublicKey(EncodeCustomPublicKey(2048, bad, new BigInteger(2), new BigInteger(4))));
                Assert.DoesNotContain("rate limit", error.Message, StringComparison.OrdinalIgnoreCase);
            }

            // Budget still available for a real custom safe prime after many cheap rejects.
            DiffieHellmanPublicKey key = new DiffieHellmanPublicKey(2048, Ffdhe2048(), new BigInteger(2), new BigInteger(4));
            Assert.True(key.CustomModulusValidated);
        }

        [Fact]
        public void CustomGroupPrimalityChecksAreRateLimited()
        {
            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();

            for (int i = 0; i < DiffieHellmanPublicKey.MaxCustomGroupPrimalityChecksPerSecond; i++)
                Assert.True(DiffieHellmanPublicKey.TryChargePrimalityBudgetForTests());

            Assert.False(DiffieHellmanPublicKey.TryChargePrimalityBudgetForTests());
        }

        [Fact]
        public void CheapCustomGroupPrimalityChecksAreRateLimited()
        {
            DiffieHellmanPublicKey.ClearValidatedCustomGroupCache();

            for (int i = 0; i < DiffieHellmanPublicKey.MaxCheapCustomGroupPrimalityChecksPerSecond; i++)
                Assert.True(DiffieHellmanPublicKey.TryChargeCheapPrimalityBudgetForTests());

            Assert.False(DiffieHellmanPublicKey.TryChargeCheapPrimalityBudgetForTests());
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
