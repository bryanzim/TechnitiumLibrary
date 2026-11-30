using System;
using System.IO;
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

        [Fact]
        public void CachedTtlCapSurvivesReload()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.14")));
            address.CapTtl(5);

            DnsResourceRecord loaded = RoundTrip(address);
            loaded.SetExpiry(10, 3600, 0, 30);

            Assert.Equal(5u, loaded.OriginalTtlValue);
        }

        [Fact]
        public void AnUncappedCacheRecordStillHonorsTheMinimumTtl()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 5, new DnsARecordData(IPAddress.Parse("192.0.2.15")));

            DnsResourceRecord loaded = RoundTrip(address);
            loaded.SetExpiry(10, 3600, 0, 30);

            Assert.Equal(10u, loaded.OriginalTtlValue);
        }

        [Fact]
        public void VersionTwoCacheRecordsDoNotKeepATtlCap()
        {
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 5, new DnsARecordData(IPAddress.Parse("192.0.2.16")));

            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                writer.Write((byte)2);
                writer.Write(address.Name);
                writer.Write((ushort)address.Type);
                writer.Write((ushort)address.Class);
                writer.Write(address.OriginalTtlValue);
                writer.Write(false);
                writer.Flush();
                address.RDATA.WriteTo(stream);
                writer.Write(false);
                writer.Write(false);
                writer.Write(0L);
                writer.Write(0L);
                writer.Write(30u);
                writer.Write((byte)DnssecStatus.Unknown);
                writer.Flush();

                stream.Position = 0;
                DnsResourceRecord loaded = DnsResourceRecord.ReadCacheRecordFrom(reader, delegate { });
                loaded.SetExpiry(10, 3600, 0, 30);

                Assert.Equal(10u, loaded.OriginalTtlValue);
            }
        }

        static DnsResourceRecord RoundTrip(DnsResourceRecord record)
        {
            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                record.WriteCacheRecordTo(writer, delegate { });
                writer.Flush();
                stream.Position = 0;

                return DnsResourceRecord.ReadCacheRecordFrom(reader, delegate { });
            }
        }

        static DnsResourceRecord Rrsig(string name, DnsResourceRecordType typeCovered, uint originalTtl, uint lifetimeSeconds)
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(typeCovered, DnssecAlgorithm.ECDSAP256SHA256, 2, originalTtl, now + lifetimeSeconds, now - 60, 1, "example.com", new byte[64]);
            return new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 86400, data);
        }
    }
}
