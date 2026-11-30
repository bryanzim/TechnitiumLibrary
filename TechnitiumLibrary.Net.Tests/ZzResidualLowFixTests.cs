using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using TechnitiumLibrary.Net.UPnP.Networking;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZzResidualLowFixTests
    {
        [Fact]
        public void LegacySymmetricAlgorithmsRequireOptIn()
        {
            Assert.Throws<CryptoException>(() => new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.DES, 64));
            Assert.Throws<CryptoException>(() => new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.RC2, 128));
            Assert.Throws<CryptoException>(() => new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.RC4, 128));

            using SymmetricCryptoKey des = new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.DES, 64, allowLegacyAlgorithms: true);
            Assert.Equal(SymmetricEncryptionAlgorithm.DES, des.Algorithm);
        }

        [Fact]
        public void PreferDefaultGatewayMovesMatchingDeviceFirst()
        {
            InternetGatewayDevice[] devices = new InternetGatewayDevice[]
            {
                CreateDevice(IPAddress.Parse("192.168.1.2")),
                CreateDevice(IPAddress.Parse("192.168.1.1")),
                CreateDevice(IPAddress.Parse("192.168.1.3")),
            };

            InternetGatewayDevice.PreferDefaultGateway(devices, IPAddress.Parse("192.168.1.10"), preferredGateway: IPAddress.Parse("192.168.1.1"));
            Assert.Equal(IPAddress.Parse("192.168.1.1"), devices[0].DeviceIP);
            Assert.Equal(IPAddress.Parse("192.168.1.2"), devices[1].DeviceIP);
        }

        [Fact]
        public async Task SocksNegativeUdpResolveExpires()
        {
            ConcurrentDictionary<string, long> allowed = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            DomainEndPoint domain = new DomainEndPoint("missing.invalid", 53);

            Assert.False(await SocksProxyServer.RememberUdpDestinationAsync(allowed, domain, resolver: (host, ct) => throw new Exception("dns down")));
            Assert.Contains(allowed.Keys, static k => k.StartsWith('!'));

            foreach (string key in allowed.Keys)
            {
                if (key.StartsWith('!'))
                    allowed[key] = Environment.TickCount64 - 1;
            }

            bool remembered = await SocksProxyServer.RememberUdpDestinationAsync(allowed, domain, resolver: (host, ct) => Task.FromResult(new[] { IPAddress.Parse("1.1.1.1") }));
            Assert.True(remembered);
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53)));
        }

        static InternetGatewayDevice CreateDevice(IPAddress deviceIP)
        {
            return (InternetGatewayDevice)Activator.CreateInstance(
                typeof(InternetGatewayDevice),
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
                binder: null,
                args: new object[] { deviceIP, IPAddress.Parse("192.168.1.10"), null!, null! },
                culture: null)!;
        }
    }
}
