using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class LoadBalancingBindPreferTests
    {
        // implements only the family overload: the interface default must route the preferred-address overload to it
        private sealed class LegacyManager : IProxyServerConnectionManager
        {
            public int FamilyCalls;

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default) => throw new NotSupportedException();

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
            {
                FamilyCalls++;
                return Task.FromResult<IProxyServerBindHandler>(new StubBindHandler());
            }

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new NotSupportedException();
        }

        private sealed class PreferAwareManager : IProxyServerConnectionManager
        {
            public readonly List<(AddressFamily Family, IPAddress Prefer)> Calls = new List<(AddressFamily, IPAddress)>();

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default) => Task.FromResult(new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp));

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
            {
                return GetBindHandlerAsync(family, null);
            }

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family, IPAddress preferLocalAddress)
            {
                lock (Calls)
                    Calls.Add((family, preferLocalAddress));

                return Task.FromResult<IProxyServerBindHandler>(new StubBindHandler());
            }

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new NotSupportedException();
        }

        private sealed class StubBindHandler : IProxyServerBindHandler
        {
            public Task<Socket> AcceptAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

            public void SetExpectedRemoteEndPoint(EndPoint expectedRemoteEndPoint)
            { }

            public SocksProxyReplyCode ReplyCode { get { return SocksProxyReplyCode.Succeeded; } }

            public EndPoint ProxyRemoteEndPoint { get { return null; } }

            public EndPoint ProxyLocalEndPoint { get { return new IPEndPoint(IPAddress.Loopback, 1); } }

            public void Dispose()
            { }
        }

        private static LoadBalancingProxyServerConnectionManager Create(IProxyServerConnectionManager v4, IProxyServerConnectionManager v6 = null)
        {
            return new LoadBalancingProxyServerConnectionManager(
                new[] { v4 },
                v6 is null ? Array.Empty<IProxyServerConnectionManager>() : new[] { v6 },
                new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) });
        }

        [Fact]
        public async Task InterfaceDefaultFallsBackToTheFamilyOverload()
        {
            LegacyManager legacy = new LegacyManager();

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)legacy).GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Loopback);

            Assert.Equal(1, legacy.FamilyCalls);
        }

        [Fact]
        public async Task LoadBalancerForwardsPreferredAddressToTheSelectedChild()
        {
            PreferAwareManager child = new PreferAwareManager();
            using var lb = Create(child);
            IPAddress prefer = IPAddress.Parse("127.0.0.2");

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)lb).GetBindHandlerAsync(AddressFamily.InterNetwork, prefer);

            lock (child.Calls)
            {
                var call = Assert.Single(child.Calls);
                Assert.Equal(AddressFamily.InterNetwork, call.Family);
                Assert.Equal(prefer, call.Prefer);
            }
        }

        [Fact]
        public async Task LoadBalancerFamilyOverloadPassesNoPreference()
        {
            PreferAwareManager child = new PreferAwareManager();
            using var lb = Create(child);

            using IProxyServerBindHandler handler = await lb.GetBindHandlerAsync(AddressFamily.InterNetwork);

            lock (child.Calls)
                Assert.Null(Assert.Single(child.Calls).Prefer);
        }

        [Fact]
        public async Task LoadBalancerRoutesPreferredAddressByFamily()
        {
            PreferAwareManager v4 = new PreferAwareManager();
            PreferAwareManager v6 = new PreferAwareManager();
            using var lb = Create(v4, v6);

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)lb).GetBindHandlerAsync(AddressFamily.InterNetworkV6, IPAddress.IPv6Loopback);

            lock (v4.Calls)
                Assert.Empty(v4.Calls);
            lock (v6.Calls)
                Assert.Equal(IPAddress.IPv6Loopback, Assert.Single(v6.Calls).Prefer);
        }

        [Fact]
        public async Task LoadBalancerWithLegacyChildStillBinds()
        {
            LegacyManager legacy = new LegacyManager();
            using var lb = Create(legacy);

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)lb).GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Loopback);

            Assert.Equal(1, legacy.FamilyCalls);
        }

        [Fact]
        public async Task LoadBalancerBindOnDefaultChildHonoursPreferredAddress()
        {
            using var lb = Create(new DefaultProxyServerConnectionManager());

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)lb).GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Loopback);

            Assert.Equal(SocksProxyReplyCode.Succeeded, handler.ReplyCode);
            IPEndPoint local = Assert.IsType<IPEndPoint>(handler.ProxyLocalEndPoint);
            Assert.Equal(IPAddress.Loopback, local.Address);
        }

        [Fact]
        public async Task InterfaceBoundChildStaysPinnedDespitePreference()
        {
            using var lb = Create(new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback));

            using IProxyServerBindHandler handler = await ((IProxyServerConnectionManager)lb).GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Parse("127.0.0.9"));

            IPEndPoint local = Assert.IsType<IPEndPoint>(handler.ProxyLocalEndPoint);
            Assert.Equal(IPAddress.Loopback, local.Address);
        }
    }
}
