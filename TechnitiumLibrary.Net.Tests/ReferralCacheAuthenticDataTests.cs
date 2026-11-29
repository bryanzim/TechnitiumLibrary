using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 4035 §3.2.3: referral AD must consider every Authority RRset, not only the first NS.
    public sealed class ReferralCacheAuthenticDataTests
    {
        [Fact]
        public async Task SecureNsWithInsecureDsClearsAuthenticData()
        {
            DnsResourceRecord ns = new DnsResourceRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example"));
            ns.SetDnssecStatus(DnssecStatus.Secure);
            DnsResourceRecord ds = new DnsResourceRecord("child.example", DnsResourceRecordType.DS, DnsClass.IN, 300, new DnsDSRecordData(1, DnssecAlgorithm.ECDSAP256SHA256, DnssecDigestType.SHA256, new byte[32]));
            ds.SetDnssecStatus(DnssecStatus.Insecure);

            DnsDatagram referral = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.child.example", DnsResourceRecordType.A, DnsClass.IN)], null, [ns, ds]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(referral, false, "example");

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("host.child.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram cached = await cache.QueryAsync(request, false, true);

            Assert.NotNull(cached);
            Assert.Empty(cached.Answer);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.NS);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.DS);
            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public async Task SecureNsAndDsSetAuthenticData()
        {
            DnsResourceRecord ns = new DnsResourceRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example"));
            ns.SetDnssecStatus(DnssecStatus.Secure);
            DnsResourceRecord ds = new DnsResourceRecord("child.example", DnsResourceRecordType.DS, DnsClass.IN, 300, new DnsDSRecordData(1, DnssecAlgorithm.ECDSAP256SHA256, DnssecDigestType.SHA256, new byte[32]));
            ds.SetDnssecStatus(DnssecStatus.Secure);

            DnsDatagram referral = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.child.example", DnsResourceRecordType.A, DnsClass.IN)], null, [ns, ds]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(referral, false, "example");

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("host.child.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram cached = await cache.QueryAsync(request, false, true);

            Assert.NotNull(cached);
            Assert.True(cached.AuthenticData);
        }
    }
}
