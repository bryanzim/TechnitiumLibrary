using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc5001NsidTests
    {
        [Fact]
        public void EmptyQueryIdentifierIsAnEmptyPayload()
        {
            EDnsNsidOptionData nsid = new EDnsNsidOptionData();

            Assert.Empty(nsid.Data);
            Assert.Equal("", JsonData(nsid));
        }

        [Fact]
        public void ResolveEdnsOptionsAddEmptyNsidWhenFlagSet()
        {
            List<EDnsOption> options = [];
            DnsClient.AppendResolveEdnsOptions(options, advancedForwardingClientSubnet: false, eDnsClientSubnet: null, nameServerIdentifier: true);

            Assert.Single(options);
            Assert.Equal(EDnsOptionCode.NSID, options[0].Code);
            Assert.Empty(Assert.IsType<EDnsNsidOptionData>(options[0].Data).Data);

            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = DnsClient.CreateCheckingDisabledDnssecRequest(question, 1232, options);

            Assert.True(request.HasEDnsOption(EDnsOptionCode.NSID));
            Assert.Empty(Assert.IsType<EDnsNsidOptionData>(request.EDNS.Options[0].Data).Data);
        }

        [Fact]
        public void ResolveEdnsOptionsOmitNsidWhenFlagClear()
        {
            List<EDnsOption> options = [];
            DnsClient.AppendResolveEdnsOptions(options, advancedForwardingClientSubnet: false, eDnsClientSubnet: null, nameServerIdentifier: false);

            Assert.Empty(options);
        }

        [Fact]
        public void ResolveEdnsOptionsOmitWireEcsWhenAdvancedForwarding()
        {
            List<EDnsOption> options = [];
            NetworkAddress subnet = new NetworkAddress(IPAddress.Parse("192.0.2.0"), 24);
            DnsClient.AppendResolveEdnsOptions(options, advancedForwardingClientSubnet: true, eDnsClientSubnet: subnet, nameServerIdentifier: false);

            Assert.Empty(options);
        }

        [Fact]
        public void WireParseViaEDnsOptionProducesTypedNsidData()
        {
            byte[] payload = Encoding.ASCII.GetBytes("ns1.example");
            EDnsOption written = new EDnsOption(EDnsOptionCode.NSID, new EDnsNsidOptionData(payload));

            using (MemoryStream stream = new MemoryStream())
            {
                written.WriteTo(stream);
                stream.Position = 0;

                EDnsOption read = new EDnsOption(stream);
                EDnsNsidOptionData nsid = Assert.IsType<EDnsNsidOptionData>(read.Data);

                Assert.Equal(EDnsOptionCode.NSID, read.Code);
                Assert.Equal(payload, nsid.Data);
                Assert.Equal("ns1.example", JsonData(nsid));
            }
        }

        [Theory]
        [InlineData("DEADBEEF", new byte[] { 0xDE, 0xAD, 0xBE, 0xEF })]
        [InlineData("DE:AD:BE:EF", new byte[] { 0xDE, 0xAD, 0xBE, 0xEF })]
        [InlineData("ns1.example", new byte[] { (byte)'n', (byte)'s', (byte)'1', (byte)'.', (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e' })]
        public void StringConstructorAcceptsHexColonAndUtf8(string input, byte[] expected)
        {
            EDnsNsidOptionData nsid = new EDnsNsidOptionData(input);

            Assert.Equal(expected, nsid.Data);
        }

        [Fact]
        public void NonAsciiPresentationFallsBackToHex()
        {
            byte[] payload = new byte[] { 0x00, 0x41, 0xFF };
            EDnsNsidOptionData nsid = new EDnsNsidOptionData(payload);

            Assert.Equal(Convert.ToHexStringLower(payload), JsonData(nsid));
        }

        static string JsonData(EDnsNsidOptionData nsid)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                using (Utf8JsonWriter writer = new Utf8JsonWriter(stream))
                    nsid.SerializeTo(writer);

                using (JsonDocument document = JsonDocument.Parse(stream.ToArray()))
                    return document.RootElement.GetProperty("Data").GetString()!;
            }
        }
    }
}
