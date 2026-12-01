using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NameServerPrivateAddressTests
    {
        public static IEnumerable<object[]> BlockedAddresses()
        {
            foreach (string address in new[]
            {
                "127.0.0.1", "127.1.2.3", "0.0.0.0", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254",
                "100.64.0.1", "224.0.0.1", "255.255.255.255", "192.0.2.10",
                "::", "::1", "fe80::1", "fd00::1", "fd00:ec2::254", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "2001:db8::1"
            })
            {
                yield return new object[] { address };
            }
        }

        public static IEnumerable<object[]> PublicAddresses()
        {
            foreach (string address in new[] { "8.8.8.8", "1.1.1.1", "198.41.0.4", "2001:4860:4860::8888", "2606:4700:4700::1111" })
                yield return new object[] { address };
        }

        [Theory]
        [MemberData(nameof(BlockedAddresses))]
        public void PrivateAndSpecialAddressesAreRejectedByDefault(string address)
        {
            Assert.False(NameServerAddress.IsAllowedNameServerAddress(IPAddress.Parse(address), false));
        }

        [Theory]
        [MemberData(nameof(BlockedAddresses))]
        public void PrivateAndSpecialAddressesAreAllowedWhenOptedIn(string address)
        {
            Assert.True(NameServerAddress.IsAllowedNameServerAddress(IPAddress.Parse(address), true));
        }

        [Theory]
        [MemberData(nameof(PublicAddresses))]
        public void PublicAddressesAreAlwaysAllowed(string address)
        {
            Assert.True(NameServerAddress.IsAllowedNameServerAddress(IPAddress.Parse(address), false));
            Assert.True(NameServerAddress.IsAllowedNameServerAddress(IPAddress.Parse(address), true));
        }

        [Theory]
        [MemberData(nameof(BlockedAddresses))]
        public void GlueWithPrivateAddressIsSkippedWhenFilterIsOn(string address)
        {
            DnsDatagram response = Referral(Glue(address));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(response, IPv6Mode.Enabled, true);

            //the NS is still returned, but only by name; no endpoint is created for the private glue
            Assert.Single(servers);
            Assert.Null(servers[0].IPEndPoint);
            Assert.Equal("ns.child.example", servers[0].Host);
        }

        [Theory]
        [MemberData(nameof(BlockedAddresses))]
        public void GlueWithPrivateAddressIsKeptWhenFilterIsOff(string address)
        {
            DnsDatagram response = Referral(Glue(address));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(response, IPv6Mode.Enabled, false);

            Assert.Contains(servers, server => (server.IPEndPoint is not null) && server.IPEndPoint.Address.Equals(IPAddress.Parse(address)));
        }

        [Theory]
        [MemberData(nameof(PublicAddresses))]
        public void GlueWithPublicAddressIsKeptWhenFilterIsOn(string address)
        {
            DnsDatagram response = Referral(Glue(address));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(response, IPv6Mode.Enabled, true);

            Assert.Contains(servers, server => (server.IPEndPoint is not null) && server.IPEndPoint.Address.Equals(IPAddress.Parse(address)));
        }

        [Fact]
        public void MixedGlueKeepsOnlyThePublicAddress()
        {
            DnsDatagram response = Referral(Glue("169.254.169.254"), Glue("10.1.2.3"), Glue("8.8.4.4"), Glue("fd00::53"));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(response, IPv6Mode.Enabled, true);

            List<IPAddress> endpoints = servers.Where(server => server.IPEndPoint is not null).Select(server => server.IPEndPoint.Address).ToList();
            Assert.Equal([IPAddress.Parse("8.8.4.4")], endpoints);
        }

        [Fact]
        public async Task RecursiveResolveIPAddressAsyncRejectsPrivateLiteralWhenDisallowed()
        {
            NameServerAddress localhost = NameServerAddress.Parse("localhost");
            NameServerAddress privateDoh = NameServerAddress.Parse("https://10.0.0.1/dns-query");

            await Assert.ThrowsAsync<DnsClientException>(() => localhost.RecursiveResolveIPAddressAsync(allowPrivateNameServers: false));
            await Assert.ThrowsAsync<DnsClientException>(() => privateDoh.RecursiveResolveIPAddressAsync(allowPrivateNameServers: false));

            await localhost.RecursiveResolveIPAddressAsync(allowPrivateNameServers: true);
            Assert.NotNull(localhost.IPEndPoint);
            Assert.True(IPAddress.IsLoopback(localhost.IPEndPoint.Address));

            await privateDoh.RecursiveResolveIPAddressAsync(allowPrivateNameServers: true);
            Assert.Equal(IPAddress.Parse("10.0.0.1"), privateDoh.IPEndPoint.Address);
        }

        [Fact]
        public void DnsClientDisallowsPrivateNameServersByDefault()
        {
            DnsClient client = new DnsClient(IPAddress.Parse("8.8.8.8"));

            Assert.False(client.AllowPrivateNameServers);

            client.AllowPrivateNameServers = true;
            Assert.True(client.AllowPrivateNameServers);
        }

        [Fact]
        public void ResolverContextDisallowsPrivateNameServersByDefault()
        {
            Assert.False(new DnsClient.ResolverContext().AllowPrivateNameServers);
            Assert.True(new DnsClient.ResolverContext { AllowPrivateNameServers = true }.AllowPrivateNameServers);
        }

        [Fact]
        public void DnsCacheDisallowsPrivateGlueByDefault()
        {
            Assert.False(new DnsCache().AllowPrivateGlue);
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("0.0.0.0")]
        [InlineData("10.0.0.1")]
        [InlineData("169.254.169.254")]
        [InlineData("::1")]
        [InlineData("fd00::1")]
        public async Task DnsCacheDropsPrivateGlueByDefault(string address)
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(NsAnswer(Glue(address)));

            DnsDatagram cached = await QueryNs(cache);

            Assert.DoesNotContain(cached.Additional, record => (record.Type == DnsResourceRecordType.A) || (record.Type == DnsResourceRecordType.AAAA));
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.0.0.1")]
        [InlineData("169.254.169.254")]
        [InlineData("fd00::1")]
        public async Task DnsCacheKeepsPrivateGlueWhenOptedIn(string address)
        {
            DnsCache cache = new DnsCache { AllowPrivateGlue = true };
            cache.CacheResponse(NsAnswer(Glue(address)));

            DnsDatagram cached = await QueryNs(cache);

            Assert.Single(cached.Additional, record => (record.Type == DnsResourceRecordType.A) || (record.Type == DnsResourceRecordType.AAAA));
        }

        [Fact]
        public async Task DnsCacheKeepsPublicGlueByDefault()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(NsAnswer(Glue("8.8.8.8"), Glue("10.0.0.1"), Glue("2001:4860:4860::8888")));

            DnsDatagram cached = await QueryNs(cache);

            List<IPAddress> addresses = cached.Additional
                .Where(record => (record.Type == DnsResourceRecordType.A) || (record.Type == DnsResourceRecordType.AAAA))
                .Select(record => record.Type == DnsResourceRecordType.A ? ((DnsARecordData)record.RDATA).Address : ((DnsAAAARecordData)record.RDATA).Address)
                .ToList();

            Assert.Equal(2, addresses.Count);
            Assert.Contains(IPAddress.Parse("8.8.8.8"), addresses);
            Assert.Contains(IPAddress.Parse("2001:4860:4860::8888"), addresses);
        }

        static DnsResourceRecord Glue(string address)
        {
            IPAddress ip = IPAddress.Parse(address);

            DnsResourceRecord record = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? new DnsResourceRecord("ns.child.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(ip))
                : new DnsResourceRecord("ns.child.example", DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(ip));

            record.SetDnssecStatus(DnssecStatus.Indeterminate);
            return record;
        }

        static DnsDatagram Referral(params DnsResourceRecord[] glue)
        {
            DnsResourceRecord ns = new DnsResourceRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example"));

            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.child.example", DnsResourceRecordType.A, DnsClass.IN)], null, [ns], glue);
        }

        static DnsDatagram NsAnswer(params DnsResourceRecord[] glue)
        {
            DnsResourceRecord ns = new DnsResourceRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example"));

            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN)], [ns], additional: glue);
        }

        static async Task<DnsDatagram> QueryNs(DnsCache cache)
        {
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN)]);

            DnsDatagram cached = await cache.QueryAsync(request);
            Assert.NotNull(cached);
            return cached;
        }
    }
}
