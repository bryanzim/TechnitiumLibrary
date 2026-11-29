using System;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ValidatedTtlCapTests
    {
        [Fact]
        public void CapValidatedRrsetTtlUsesTheRrsigOriginalTtl()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 86400, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsResourceRecord rrsigRecord = Rrsig(address.Name, DnsResourceRecordType.A, originalTtl: 300, lifetimeSeconds: 3600);

            DnsClient.CapValidatedRrsetTtl([address], rrsigRecord, (DnsRRSIGRecordData)rrsigRecord.RDATA);

            Assert.Equal(300u, address.OriginalTtlValue);
            Assert.Equal(300u, rrsigRecord.OriginalTtlValue);
        }

        [Fact]
        public void CapValidatedRrsetTtlUsesTheRemainingSignatureLifetime()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 86400, new DnsARecordData(IPAddress.Parse("192.0.2.11")));
            DnsResourceRecord rrsigRecord = Rrsig(address.Name, DnsResourceRecordType.A, originalTtl: 3600, lifetimeSeconds: 90);

            DnsClient.CapValidatedRrsetTtl([address], rrsigRecord, (DnsRRSIGRecordData)rrsigRecord.RDATA);

            Assert.True(address.OriginalTtlValue <= 90u, "TTL should be at most the remaining signature lifetime");
            Assert.Equal(address.OriginalTtlValue, rrsigRecord.OriginalTtlValue);
        }

        [Fact]
        public void CapTtlNeverRaisesTheReceivedTtl()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 30, new DnsARecordData(IPAddress.Parse("192.0.2.12")));
            address.CapTtl(300);
            Assert.Equal(30u, address.OriginalTtlValue);
        }

        [Fact]
        public void SetExpiryDoesNotRaiseAnRrsigCappedTtl()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.13")));
            address.CapTtl(5);
            address.SetExpiry(10, 3600, 0, 30);

            Assert.Equal(5u, address.OriginalTtlValue);
        }

        static DnsResourceRecord Rrsig(string name, DnsResourceRecordType typeCovered, uint originalTtl, uint lifetimeSeconds)
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(typeCovered, DnssecAlgorithm.ECDSAP256SHA256, 2, originalTtl, now + lifetimeSeconds, now - 60, 1, "example.com", new byte[64]);
            return new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 86400, data);
        }
    }
}
