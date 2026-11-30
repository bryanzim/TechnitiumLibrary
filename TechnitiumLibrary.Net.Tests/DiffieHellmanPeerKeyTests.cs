using System;
using System.Diagnostics;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DiffieHellmanPeerKeyTests
    {
        [Fact]
        public void ComputeKeyRejectsAGroupMismatchQuickly()
        {
            DiffieHellman local = new DiffieHellman(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);
            DiffieHellman peer = new DiffieHellman(DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT, KeyAgreementKeyDerivationFunction.Hash, KeyAgreementKeyDerivationHashAlgorithm.SHA256);

            Stopwatch stopwatch = Stopwatch.StartNew();
            Assert.Throws<CryptoException>(() => local.DeriveKeyMaterial(peer.GetPublicKey()));
            stopwatch.Stop();

            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2), "Peer-key rejection took too long: " + stopwatch.Elapsed);
        }

        [Fact]
        public void WireParseWithoutCustomValidationOnlyChecksShapeForNamedGroups()
        {
            DiffieHellmanPublicKey named = new DiffieHellmanPublicKey(DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT, 3);
            DiffieHellmanPublicKey parsed = new DiffieHellmanPublicKey(named.PublicKey(), validateCustomModulus: false);

            Assert.Equal(named.Group, parsed.Group);
            Assert.Equal(named.P, parsed.P);
            Assert.Equal(named.X, parsed.X);
        }
    }
}
