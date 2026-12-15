using System;
using System.Collections.Generic;
using System.IO;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 9460: alias-mode (priority 0) ignores bad params; cache TargetName "." glue rules.
    public sealed class SvcbAliasModeParamTests
    {
        sealed class InspectableCache : DnsCache
        {
            public IReadOnlyList<DnsResourceRecord> GlueOf(DnsResourceRecord record)
            {
                return GetRecordInfo(record).GlueRecords ?? Array.Empty<DnsResourceRecord>();
            }
        }

        [Fact]
        public void AliasModeSwallowsInvalidAlpnParams()
        {
            // priority=0, target=alias.example., alpn with empty value — service mode rejects this.
            byte[] wire = new byte[]
            {
                0x00, 0x15,
                0x00, 0x00, // priority 0
                5, (byte)'a', (byte)'l', (byte)'i', (byte)'a', (byte)'s',
                7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
                0,
                0x00, 0x01, // alpn
                0x00, 0x00  // empty value
            };

            DnsSVCBRecordData alias = new DnsSVCBRecordData(new MemoryStream(wire, writable: false));
            Assert.Equal(0, alias.SvcPriority);
            Assert.Equal("alias.example", alias.TargetName);
            Assert.True(alias.SvcParams.ContainsKey(DnsSvcParamKey.ALPN));
            Assert.IsType<DnsSvcUnknownParamValue>(alias.SvcParams[DnsSvcParamKey.ALPN]);
        }

        [Fact]
        public void AliasModeDotTargetDoesNotAttachGlue()
        {
            DnsResourceRecord alias = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN, 300,
                new DnsSVCBRecordData(0, "", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            DnsResourceRecord glue = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            glue.SetDnssecStatus(DnssecStatus.Insecure);

            InspectableCache cache = new InspectableCache();
            cache.CacheResponse(new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN)],
                [alias],
                additional: [glue]));

            Assert.Empty(cache.GlueOf(alias));
        }

        [Fact]
        public void AliasModeOwnerEqualsTargetDoesNotAttachGlue()
        {
            // RFC 9460 §2.4.2: AliasMode TargetName equal to the owner is treated like "." (no glue).
            DnsResourceRecord alias = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN, 300,
                new DnsSVCBRecordData(0, "svc.example.com", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            DnsResourceRecord glue = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.7")));
            glue.SetDnssecStatus(DnssecStatus.Insecure);

            InspectableCache cache = new InspectableCache();
            cache.CacheResponse(new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN)],
                [alias],
                additional: [glue]));

            Assert.Empty(cache.GlueOf(alias));
        }

        [Fact]
        public void ServiceModeDotTargetUsesOwnerNameForGlue()
        {
            DnsResourceRecord service = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN, 300,
                new DnsSVCBRecordData(1, "", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            DnsResourceRecord glue = new DnsResourceRecord("svc.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.9")));
            glue.SetDnssecStatus(DnssecStatus.Insecure);

            InspectableCache cache = new InspectableCache();
            cache.CacheResponse(new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("svc.example.com", DnsResourceRecordType.HTTPS, DnsClass.IN)],
                [service],
                additional: [glue]));

            Assert.Contains(cache.GlueOf(service), r => (r.Type == DnsResourceRecordType.A) && ((DnsARecordData)r.RDATA).Address.Equals(IPAddress.Parse("192.0.2.9")));
        }
    }
}
