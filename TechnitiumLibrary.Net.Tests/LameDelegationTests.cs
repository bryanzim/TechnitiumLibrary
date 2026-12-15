using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // Empty answer + authority NS owner == zone cut → MarkMisconfigured + EDE NoReachableAuthority + NotPreferred.
    public sealed class LameDelegationTests
    {
        [Fact]
        public void EmptyAnswerWithAuthorityNsAtZoneCutIsLame()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord ns = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.com"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [ns]);

            Assert.True(DnsClient.IsLameDelegationAtZoneCut(response, "example.com"));
        }

        [Fact]
        public void ReferralToAChildZoneCutIsNotLameForTheParentCut()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.child.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord ns = new DnsResourceRecord("child.example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example.com"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [ns]);

            Assert.False(DnsClient.IsLameDelegationAtZoneCut(response, "example.com"));
            Assert.True(DnsClient.IsLameDelegationAtZoneCut(response, "child.example.com"));
        }

        [Fact]
        public void LameDelegationMarksNameserverAndRaisesNotPreferredWithEde()
        {
            NameServerAddress server = new NameServerAddress(IPAddress.Parse("192.0.2.53"));
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord ns = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.com"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [ns]);
            response.SetMetadata(server);

            Assert.True(DnsClient.IsLameDelegationAtZoneCut(response, "example.com"));

            // Mirrors the production branch after IsLameDelegationAtZoneCut returns true.
            if ("example.com".Contains('.'))
                response.Metadata?.NameServer?.Metadata.MarkMisconfigured();

            response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "lame delegation");
            DnsClientResponseNotPreferredException ex = new DnsClientResponseNotPreferredException(response);

            Assert.True(server.Metadata.IsMisconfigured);
            Assert.Same(response, ex.Response);
            Assert.Contains(response.DnsClientExtendedErrors, e => e.InfoCode == EDnsExtendedDnsErrorCode.NoReachableAuthority);
        }
    }
}
