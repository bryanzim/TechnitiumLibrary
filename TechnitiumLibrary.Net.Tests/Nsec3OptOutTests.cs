using System;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Nsec3OptOutTests
    {
        [Fact]
        public async Task OptOutCoverOfTheNextCloserIsNotAnAuthenticatedNxDomain()
        {
            // RFC 5155: Opt-Out only covers an insecure delegation gap. Callers must not treat this as NxDomain.
            DnsResourceRecord record = OptOutSpan("example.com");

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { record }, "www.example.com", DnsResourceRecordType.A, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.OptOut, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public async Task OptOutDoesNotProveAWildcardExpansion()
        {
            DnsResourceRecord record = OptOutSpan("example.com");

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { record }, "www.example.com", DnsResourceRecordType.A, true, "www.example.com", "example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.OptOut, proof);
        }

        [Fact]
        public async Task ANonOptOutCoverStillProvesAWildcardExpansion()
        {
            DnsResourceRecord record = OptOutSpan("example.com", DnssecNSEC3Flags.None);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { record }, "www.example.com", DnsResourceRecordType.A, true, "www.example.com", "example.com");

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void WildcardOptOutIsNotAcceptedAsProof()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, SecureAddress("www.example.com", IPAddress.Parse("192.0.2.1")));

            DnsClientResponseDnssecValidationException ex = Assert.Throws<DnsClientResponseDnssecValidationException>(() => DnsClient.ValidateWildcardExpansionProof(response, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.OptOut));

            Assert.Contains("Wildcard", ex.Message);
            Assert.Equal(DnssecStatus.Secure, response.Answer[0].DnssecStatus);
        }

        [Fact]
        public void AnAuthenticatedWildcardProofIsStillAccepted()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, SecureAddress("www.example.com", IPAddress.Parse("192.0.2.1")));

            DnsClient.ValidateWildcardExpansionProof(response, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.NxDomain);

            Assert.Equal(DnssecStatus.Secure, response.Answer[0].DnssecStatus);
        }

        [Fact]
        public void NxDomainOptOutMarksTheResponseInsecure()
        {
            DnsResourceRecord answer = SecureAddress("www.example.com", IPAddress.Parse("192.0.2.1"));
            DnsResourceRecord authority = SecureAddress("example.com", IPAddress.Parse("192.0.2.2"));
            DnsDatagram response = Response(DnsResponseCode.NxDomain, answer, authority);

            DnsClient.ValidateNxDomainProof(response, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.OptOut);

            Assert.Equal(DnssecStatus.Insecure, answer.DnssecStatus);
            Assert.Equal(DnssecStatus.Insecure, authority.DnssecStatus);
            Assert.NotEqual(DnssecStatus.Secure, answer.DnssecStatus);
        }

        [Fact]
        public void AnAuthenticatedNxDomainProofStaysSecure()
        {
            DnsResourceRecord authority = SecureAddress("example.com", IPAddress.Parse("192.0.2.2"));
            DnsDatagram response = Response(DnsResponseCode.NxDomain, null, authority);

            DnsClient.ValidateNxDomainProof(response, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.NxDomain);

            Assert.Equal(DnssecStatus.Secure, authority.DnssecStatus);
        }

        [Fact]
        public void NoDataOptOutMarksTheResponseInsecure()
        {
            DnsResourceRecord authority = SecureAddress("example.com", IPAddress.Parse("192.0.2.2"));
            DnsDatagram response = Response(DnsResponseCode.NoError, null, authority);

            DnsClient.ValidateNoDataProof(response, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.OptOut);

            Assert.Equal(DnssecStatus.Insecure, authority.DnssecStatus);
        }

        [Fact]
        public void AuthenticatedNoDataAndInsecureDelegationStaySecure()
        {
            DnsResourceRecord noData = SecureAddress("example.com", IPAddress.Parse("192.0.2.2"));
            DnsDatagram noDataResponse = Response(DnsResponseCode.NoError, null, noData);
            DnsClient.ValidateNoDataProof(noDataResponse, "www.example.com", DnsResourceRecordType.A, DnsClass.IN, DnssecProofOfNonExistence.NoData);
            Assert.Equal(DnssecStatus.Secure, noData.DnssecStatus);

            DnsResourceRecord delegation = SecureAddress("example.com", IPAddress.Parse("192.0.2.3"));
            DnsDatagram delegationResponse = Response(DnsResponseCode.NoError, null, delegation);
            DnsClient.ValidateNoDataProof(delegationResponse, "child.example.com", DnsResourceRecordType.DS, DnsClass.IN, DnssecProofOfNonExistence.InsecureDelegation);
            Assert.Equal(DnssecStatus.Secure, delegation.DnssecStatus);
        }

        static DnsResourceRecord OptOutSpan(string zone, DnssecNSEC3Flags flags = DnssecNSEC3Flags.OptOut)
        {
            byte[] salt = Array.Empty<byte>();
            byte[] hash = DnsNSEC3RecordData.ComputeHashedOwnerName(zone, DnssecNSEC3HashAlgorithm.SHA1, 0, salt);
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, flags, 0, salt, hash, new DnsResourceRecordType[] { DnsResourceRecordType.NS, DnsResourceRecordType.SOA });

            // Owner hash equals the next hash, so the span covers every other name in the zone, including the next closer.
            DnsResourceRecord record = new DnsResourceRecord(nsec3.ComputeHashedOwnerName(zone) + "." + zone, DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsResourceRecord SecureAddress(string name, IPAddress address)
        {
            DnsResourceRecord record = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(address));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsDatagram Response(DnsResponseCode rcode, DnsResourceRecord answer, DnsResourceRecord authority = null)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, rcode,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                answer is null ? null : [answer],
                authority is null ? null : [authority]);
        }
    }
}
