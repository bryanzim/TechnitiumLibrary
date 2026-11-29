using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralDsProofTests
    {
        [Fact]
        public void InsecureDelegationMarksAuthorityNsInsecure()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = Referral(ns);

            DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.InsecureDelegation);

            Assert.Equal(DnssecStatus.Insecure, ns.DnssecStatus);
        }

        [Fact]
        public void OptOutMarksAuthorityNsInsecure()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = Referral(ns);

            DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.OptOut);

            Assert.Equal(DnssecStatus.Insecure, ns.DnssecStatus);
        }

        [Fact]
        public void NoDataWithoutNsBitIsBogus()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.evil.example");
            DnsDatagram response = Referral(ns);

            DnsClientResponseDnssecValidationException ex = Assert.Throws<DnsClientResponseDnssecValidationException>(() =>
                DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.NoData));

            Assert.Same(response, ex.Response);
            Assert.Equal(DnssecStatus.Secure, ns.DnssecStatus);
        }

        [Fact]
        public void UnsupportedNsec3IterationsDoesNotMarkAuthorityNsInsecure()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = Referral(ns);

            DnsClientResponseDnssecValidationException ex = Assert.Throws<DnsClientResponseDnssecValidationException>(() =>
                DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue));

            Assert.Same(response, ex.Response);
            Assert.Equal(DnssecStatus.Secure, ns.DnssecStatus);
            Assert.NotEqual(DnssecStatus.Insecure, ns.DnssecStatus);
        }

        [Fact]
        public async Task ReferralWithUnsupportedNsec3IterationsIsNotAnInsecureDelegation()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [ns, HighIterationNsec3("example.com")]);

            Tuple<bool, IReadOnlyList<DnsResourceRecord>> ds = await DnsClient.TryGetDSFromResponseAsync(response, "child.example.com");

            Assert.False(ds.Item1);
            Assert.Null(ds.Item2);
            Assert.Equal(DnssecStatus.Secure, ns.DnssecStatus);
        }

        [Fact]
        public async Task DsNodataWithUnsupportedNsec3IterationsIsNotAnUnsignedZone()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example.com", DnsResourceRecordType.DS, DnsClass.IN)],
                null,
                [HighIterationNsec3("example.com")]);

            Tuple<bool, IReadOnlyList<DnsResourceRecord>> ds = await DnsClient.TryGetDSFromResponseAsync(response, "child.example.com");

            Assert.False(ds.Item1);
            Assert.Null(ds.Item2);
        }

        [Fact]
        public async Task NxDomainWithUnsupportedNsec3IterationsDoesNotProveAnUnsignedZone()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NxDomain,
                [new DnsQuestionRecord("child.example.com", DnsResourceRecordType.DS, DnsClass.IN)],
                null,
                [HighIterationNsec3("example.com")]);

            Tuple<bool, IReadOnlyList<DnsResourceRecord>> ds = await DnsClient.TryGetDSFromResponseAsync(response, "child.example.com");

            Assert.False(ds.Item1);
            Assert.Null(ds.Item2);
        }

        static DnsResourceRecord HighIterationNsec3(string zone)
        {
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 101, new byte[] { 0xAA }, new byte[20], new DnsResourceRecordType[] { DnsResourceRecordType.NS });
            return new DnsResourceRecord("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA." + zone, DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
        }

        static DnsResourceRecord SecureNs(string owner, string target)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData(target));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsDatagram Referral(DnsResourceRecord ns)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(ns.Name, DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [ns]);
        }
    }
}
