using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NameServerAddressPtrHostTests
    {
        [Fact]
        public async Task PtrResultDoesNotChangeHostForIpOnlyServer()
        {
            NameServerAddress server = new NameServerAddress(IPAddress.Parse("192.0.2.53"));

            await server.ResolveDomainNameAsync(new PtrClient("attacker.example"));

            Assert.Equal("192.0.2.53", server.Host);
            Assert.Null(server.DomainEndPoint);
            Assert.Equal("attacker.example", server.PtrDomainName);
        }

        [Fact]
        public async Task PtrResultDoesNotChangeHostForTlsServer()
        {
            NameServerAddress server = new NameServerAddress(new IPEndPoint(IPAddress.Parse("192.0.2.53"), 853), DnsTransportProtocol.Tls);

            await server.ResolveDomainNameAsync(new PtrClient("victim-bank.example"));

            Assert.Equal("192.0.2.53", server.Host);
            Assert.Equal(853, server.Port);
            Assert.Null(server.DomainEndPoint);
            Assert.Equal("victim-bank.example", server.PtrDomainName);
        }

        [Fact]
        public async Task PtrResultDoesNotReplaceConstructedDomain()
        {
            NameServerAddress server = new NameServerAddress("dns.example", IPAddress.Parse("192.0.2.53"));

            await server.ResolveDomainNameAsync(new PtrClient("other.example"));

            Assert.Equal("dns.example", server.Host);
            Assert.Equal("dns.example", server.DomainEndPoint.Address);
            Assert.Equal("other.example", server.PtrDomainName);
        }

        [Fact]
        public async Task PtrResultDoesNotChangeDohHost()
        {
            NameServerAddress server = new NameServerAddress(new Uri("https://doh.example/dns-query"), IPAddress.Parse("192.0.2.53"));

            await server.ResolveDomainNameAsync(new PtrClient("other.example"));

            Assert.Equal("doh.example", server.Host);
        }

        [Fact]
        public async Task FailedPtrLookupLeavesPtrNameUnset()
        {
            NameServerAddress server = new NameServerAddress(IPAddress.Parse("192.0.2.53"));

            await server.ResolveDomainNameAsync(new ThrowingClient());

            Assert.Equal("192.0.2.53", server.Host);
            Assert.Null(server.PtrDomainName);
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
                DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, [question], [answer]);
                return Task.FromResult(response);
            }
        }

        sealed class ThrowingClient : IDnsClient
        {
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                throw new InvalidOperationException("no PTR");
            }
        }
    }
}
