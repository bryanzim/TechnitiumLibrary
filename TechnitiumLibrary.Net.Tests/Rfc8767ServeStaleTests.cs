using System;
using System.Threading;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc8767ServeStaleTests
    {
        [Fact]
        public void SetExpiryMarksAZeroTtlRecordStaleAndExpiredWithoutServeStale()
        {
            DnsResourceRecord record = Address(0);
            record.SetExpiry(0, 3600, 86400, 30);
            WaitUntilStale(record);

            Assert.True(record.IsStale);
            Assert.True(record.IsExpired(serveStale: false));
            Assert.False(record.IsExpired(serveStale: true));
            Assert.Equal(30u, record.TTL);
        }

        [Fact]
        public void ServeStaleWindowOfZeroMakesAStaleRecordFullyExpired()
        {
            DnsResourceRecord record = Address(0);
            record.SetExpiry(0, 3600, 0, 30);
            WaitUntilStale(record);

            Assert.True(record.IsStale);
            Assert.True(record.IsExpired(serveStale: true));
            Assert.Equal(0u, record.TTL);
        }

        [Fact]
        public void IsRRSetExpiredReportsAnyExpiredMember()
        {
            DnsResourceRecord fresh = Address(300);
            fresh.SetExpiry(0, 3600, 86400, 30);

            DnsResourceRecord stale = Address(0);
            stale.SetExpiry(0, 3600, 0, 30);
            WaitUntilStale(stale);

            Assert.False(DnsResourceRecord.IsRRSetExpired([fresh], serveStale: true));
            Assert.True(DnsResourceRecord.IsRRSetExpired([fresh, stale], serveStale: true));
            Assert.True(DnsResourceRecord.IsRRSetStale([fresh, stale]));
        }

        [Fact]
        public void ServeStaleTtlCannotExceedSevenDays()
        {
            DnsCache cache = new DnsCache();

            cache.ServeStaleTtl = 7 * 24 * 60 * 60;
            Assert.Equal(7u * 24 * 60 * 60, cache.ServeStaleTtl);

            Assert.Throws<ArgumentOutOfRangeException>(() => cache.ServeStaleTtl = (7 * 24 * 60 * 60) + 1);
        }

        [Fact]
        public void ServeStaleAnswerTtlCannotExceedFiveMinutes()
        {
            DnsCache cache = new DnsCache();

            cache.ServeStaleAnswerTtl = 300;
            Assert.Equal(300u, cache.ServeStaleAnswerTtl);

            Assert.Throws<ArgumentOutOfRangeException>(() => cache.ServeStaleAnswerTtl = 301);
        }

        static DnsResourceRecord Address(uint ttl)
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
        }

        static void WaitUntilStale(DnsResourceRecord record)
        {
            for (int i = 0; i < 50 && !record.IsStale; i++)
                Thread.Sleep(1);

            Assert.True(record.IsStale);
        }
    }
}
