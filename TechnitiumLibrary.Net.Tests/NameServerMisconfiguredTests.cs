using System;
using System.Net;
using System.Reflection;
using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 9520 §3.2: misconfigured name servers are skipped for a capped TTL (max 5 minutes).
    public sealed class NameServerMisconfiguredTests
    {
        [Fact]
        public void MisconfiguredMarkTtlIsFiveMinutes()
        {
            Assert.Equal(300, NameServerMetadata.MisconfiguredMarkTtlSeconds);
        }

        [Fact]
        public void MarkMisconfiguredSetsIsMisconfiguredUntilExpiry()
        {
            NameServerMetadata metadata = new NameServerMetadata();
            Assert.False(metadata.IsMisconfigured);

            metadata.MarkMisconfigured();
            Assert.True(metadata.IsMisconfigured);

            FieldInfo expiry = typeof(NameServerMetadata).GetField("_misconfiguredMarkExpiry", BindingFlags.Instance | BindingFlags.NonPublic);
            DateTime marked = (DateTime)expiry.GetValue(metadata);
            Assert.True(marked > DateTime.UtcNow.AddSeconds(NameServerMetadata.MisconfiguredMarkTtlSeconds - 5));
            Assert.True(marked <= DateTime.UtcNow.AddSeconds(NameServerMetadata.MisconfiguredMarkTtlSeconds + 5));
        }

        [Fact]
        public void ExpiredMisconfiguredMarkIsNoLongerSkipped()
        {
            NameServerMetadata metadata = new NameServerMetadata();
            metadata.MarkMisconfigured();
            Assert.True(metadata.IsMisconfigured);

            FieldInfo expiry = typeof(NameServerMetadata).GetField("_misconfiguredMarkExpiry", BindingFlags.Instance | BindingFlags.NonPublic);
            expiry.SetValue(metadata, DateTime.UtcNow.AddSeconds(-1));

            Assert.False(metadata.IsMisconfigured);
        }

        [Fact]
        public void NameServerAddressMetadataIsSharedForSkipChecks()
        {
            // DnsClient removes / continues past name servers whose Metadata.IsMisconfigured is true.
            NameServerAddress server = new NameServerAddress(IPAddress.Parse("192.0.2.53"));
            Assert.False(server.Metadata.IsMisconfigured);

            server.Metadata.MarkMisconfigured();
            Assert.True(server.Metadata.IsMisconfigured);
        }

        [Fact]
        public void SameZoneNsReferralLoopMarksRemainingServersUnderTheCut()
        {
            NameServerAddress underCut = new NameServerAddress("ns1.example.com", IPAddress.Parse("192.0.2.1"));
            NameServerAddress alsoUnder = new NameServerAddress("ns2.example.com", IPAddress.Parse("192.0.2.2"));
            NameServerAddress outside = new NameServerAddress("ns.other.net", IPAddress.Parse("198.51.100.1"));
            NameServerAddress[] servers = [underCut, alsoUnder, outside];

            DnsClient.MarkRemainingNameServersUnderZoneCutMisconfigured(servers, fromIndex: 0, zoneCut: "example.com");

            Assert.True(underCut.Metadata.IsMisconfigured);
            Assert.True(alsoUnder.Metadata.IsMisconfigured);
            Assert.False(outside.Metadata.IsMisconfigured);
        }
    }
}
