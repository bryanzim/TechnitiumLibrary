using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NameServerAddressPoolKeyTests
    {
        [Fact]
        public async Task HashCodeAndEqualityAreStableAcrossResolveIPAddress()
        {
            NameServerAddress server = new NameServerAddress(new DomainEndPoint("ns.example", 53));
            NameServerAddress twin = new NameServerAddress(new DomainEndPoint("ns.example", 53));
            int hashBefore = server.GetHashCode();

            await server.ResolveIPAddressAsync(new AddressClient("192.0.2.77"), allowPrivateNameServers: true);

            Assert.NotNull(server.IPEndPoint);
            Assert.Equal(hashBefore, server.GetHashCode());
            Assert.Equal(twin.GetHashCode(), server.GetHashCode());
            Assert.True(server.Equals(twin));
            Assert.True(twin.Equals(server));
        }

        [Fact]
        public async Task PooledEntryCanStillBeRemovedAfterResolveIPAddress()
        {
            NameServerAddress server = new NameServerAddress(new DomainEndPoint("ns.example", 53));
            ConcurrentDictionary<NameServerAddress, int> pool = new ConcurrentDictionary<NameServerAddress, int>();
            pool[server] = 1;

            await server.ResolveIPAddressAsync(new AddressClient("192.0.2.77"), allowPrivateNameServers: true);

            Assert.True(pool.ContainsKey(server));
            Assert.True(pool.TryRemove(server, out int value));
            Assert.Equal(1, value);
            Assert.True(pool.IsEmpty);
        }

        [Fact]
        public async Task HashCodeAndEqualityAreStableAcrossResolveDomainName()
        {
            NameServerAddress server = new NameServerAddress(IPAddress.Parse("192.0.2.53"));
            NameServerAddress twin = new NameServerAddress(IPAddress.Parse("192.0.2.53"));
            ConcurrentDictionary<NameServerAddress, int> pool = new ConcurrentDictionary<NameServerAddress, int>();
            pool[server] = 1;
            int hashBefore = server.GetHashCode();

            await server.ResolveDomainNameAsync(new PtrClient("ptr.example"));

            Assert.Equal("ptr.example", server.PtrDomainName);
            Assert.Equal(hashBefore, server.GetHashCode());
            Assert.True(server.Equals(twin));
            Assert.True(pool.TryRemove(twin, out _));
        }

        [Fact]
        public async Task GlueIpRemainsPartOfIdentityEvenAfterResolveReplacesTheEndPoint()
        {
            NameServerAddress first = new NameServerAddress("ns.example", IPAddress.Parse("192.0.2.1"));
            NameServerAddress second = new NameServerAddress("ns.example", IPAddress.Parse("192.0.2.2"));
            int hashBefore = first.GetHashCode();

            Assert.False(first.Equals(second));

            await first.ResolveIPAddressAsync(new AddressClient("192.0.2.2"), allowPrivateNameServers: true);

            Assert.Equal("192.0.2.2", first.IPEndPoint.Address.ToString());
            Assert.Equal(hashBefore, first.GetHashCode());
            Assert.False(first.Equals(second));
        }

        [Fact]
        public void MutatingTheCallersEndPointsDoesNotChangeTheHashCode()
        {
            IPEndPoint ip = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53);
            DomainEndPoint domain = new DomainEndPoint("ns.example", 53);
            NameServerAddress server = new NameServerAddress(domain, DnsTransportProtocol.Udp);
            NameServerAddress ipServer = new NameServerAddress(ip);
            int hash = server.GetHashCode();
            int ipHash = ipServer.GetHashCode();

            domain.Address = "other.example";
            ip.Address = IPAddress.Parse("192.0.2.99");

            Assert.Equal(hash, server.GetHashCode());
            Assert.Equal(ipHash, ipServer.GetHashCode());
            Assert.True(ipServer.Equals(new NameServerAddress(IPAddress.Parse("192.0.2.1"))));
        }

        [Fact]
        public void DifferentProtocolsPortsAndDohEndpointsAreNotEqual()
        {
            NameServerAddress udp = new NameServerAddress(IPAddress.Parse("192.0.2.1"), DnsTransportProtocol.Udp);
            NameServerAddress tcp = new NameServerAddress(IPAddress.Parse("192.0.2.1"), DnsTransportProtocol.Tcp);
            NameServerAddress doh1 = new NameServerAddress(new System.Uri("https://a.example/dns-query"));
            NameServerAddress doh2 = new NameServerAddress(new System.Uri("https://b.example/dns-query"));
            NameServerAddress doh1Again = new NameServerAddress(new System.Uri("https://a.example/dns-query"));

            Assert.False(udp.Equals(tcp));
            Assert.False(doh1.Equals(doh2));
            Assert.True(doh1.Equals(doh1Again));
            Assert.Equal(doh1.GetHashCode(), doh1Again.GetHashCode());
            Assert.False(new NameServerAddress("ns.example", new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53)).Equals(new NameServerAddress("ns.example", new IPEndPoint(IPAddress.Parse("192.0.2.1"), 5353))));
        }

        [Fact]
        public void CloneWithDifferentIpIsADistinctKeyAndSameParsedInstancesMatch()
        {
            NameServerAddress parsedA = NameServerAddress.Parse("ns.example (192.0.2.1)");
            NameServerAddress parsedB = NameServerAddress.Parse("ns.example (192.0.2.1)");
            NameServerAddress cloned = parsedA.Clone(IPAddress.Parse("192.0.2.2"));

            Assert.True(parsedA.Equals(parsedB));
            Assert.Equal(parsedA.GetHashCode(), parsedB.GetHashCode());
            Assert.False(parsedA.Equals(cloned));
        }

        [Fact]
        public void ProtocolCloneKeepsConstructionIdentityAndMatchesFreshlyBuiltServer()
        {
            NameServerAddress udp = new NameServerAddress(IPAddress.Parse("192.0.2.1"), DnsTransportProtocol.Udp);
            NameServerAddress tls = udp.Clone(DnsTransportProtocol.Tls);
            NameServerAddress expected = new NameServerAddress(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 853), DnsTransportProtocol.Tls);

            Assert.True(tls.Equals(expected));
            Assert.Equal(expected.GetHashCode(), tls.GetHashCode());
        }

        sealed class AddressClient : IDnsClient
        {
            readonly IPAddress _address;

            public AddressClient(string address)
            {
                _address = IPAddress.Parse(address);
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord answer = new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(_address));
                return Task.FromResult(new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, [question], [answer]));
            }
        }

        sealed class PtrClient : IDnsClient
        {
            readonly string _ptr;

            public PtrClient(string ptr)
            {
                _ptr = ptr;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord answer = new DnsResourceRecord(question.Name, DnsResourceRecordType.PTR, DnsClass.IN, 300, new DnsPTRRecordData(_ptr));
                return Task.FromResult(new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, [question], [answer]));
            }
        }
    }
}
