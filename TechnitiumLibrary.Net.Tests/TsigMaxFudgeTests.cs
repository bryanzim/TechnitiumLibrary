using System;
using System.Collections.Generic;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TsigMaxFudgeTests
    {
        [Fact]
        public void TheFudgeCapIsTheRecommendedThreeHundredSeconds()
        {
            Assert.Equal(300, DnsDatagram.MaxTsigFudge);
        }

        [Fact]
        public void TimeValidationRejectsAFudgeAboveTheCapEvenWhenTheTimeFits()
        {
            DateTime now = DateTime.UtcNow;
            ulong timeSigned = (ulong)new DateTimeOffset(now).ToUnixTimeSeconds();

            Assert.True(DnsDatagram.IsTsigTimeValid(timeSigned, 300, now));
            Assert.True(DnsDatagram.IsTsigTimeValid(timeSigned - 300, 300, now));
            Assert.False(DnsDatagram.IsTsigTimeValid(timeSigned - 301, 300, now));

            // Within the huge window, but the window itself is not acceptable.
            Assert.False(DnsDatagram.IsTsigTimeValid(timeSigned - 3600, 3601, now));
            Assert.False(DnsDatagram.IsTsigTimeValid(timeSigned, 301, now));
            Assert.False(DnsDatagram.IsTsigTimeValid(timeSigned, ushort.MaxValue, now));
        }

        [Fact]
        public void ARequestSignedWithAnOversizedFudgeIsRejectedWithBadTime()
        {
            TsigKey key = new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> keys = new Dictionary<string, TsigKey> { { key.KeyName, key } };

            DnsDatagram ok = DnsWire.RoundTrip(Query().SignRequest(key, 300));
            Assert.True(ok.VerifySignedRequest(keys, out _, out _));

            DnsDatagram oversized = DnsWire.RoundTrip(Query().SignRequest(key, 3600));
            Assert.False(oversized.VerifySignedRequest(keys, out DnsDatagram unsignedRequest, out DnsDatagram errorResponse));
            Assert.Null(unsignedRequest);
            Assert.NotNull(errorResponse);
        }

        [Fact]
        public void AResponseWithAnOversizedFudgeIsNotAccepted()
        {
            TsigKey key = new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> keys = new Dictionary<string, TsigKey> { { key.KeyName, key } };

            DnsDatagram signedRequest = Query().SignRequest(key, 3600);
            DnsDatagram response = new DnsDatagram(signedRequest.Identifier, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, signedRequest.Question);
            DnsDatagram signedResponse = DnsWire.RoundTrip(response.SignResponse(signedRequest, keys));

            bool verified = signedResponse.VerifySignedResponse(signedRequest, key, out _, out _, out _, out DnsTsigError error, out _);

            Assert.False(verified);
            Assert.Equal(DnsTsigError.BADTIME, error);
        }

        static DnsDatagram Query()
        {
            return new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }
    }
}
