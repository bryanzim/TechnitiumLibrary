using System;
using System.Collections.Generic;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpSoapFallbackTests
    {
        static readonly Uri PppUrl = new Uri("http://192.168.1.1/ppp");
        static readonly Uri IpUrl = new Uri("http://192.168.1.1/ip");
        const string Soap = "<u:GetSpecificPortMappingEntry xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\"></u:GetSpecificPortMappingEntry>";

        static InternetGatewayDevice.UpnpResponse Ok()
        {
            return new InternetGatewayDevice.UpnpResponse(200, "OK", Array.Empty<byte>());
        }

        [Fact]
        public void DefinitiveErrorFromFirstServiceIsNotRetriedOnTheSecond()
        {
            List<string> services = new List<string>();

            InternetGatewayDeviceException ex = Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, IpUrl, Soap, "GetSpecificPortMappingEntry", (url, soap, fn, svc) =>
            {
                services.Add(svc);
                throw new InternetGatewayDeviceException(714, "no such entry");
            }));

            Assert.Equal(714, ex.ErrorCode);
            Assert.Equal(new[] { "WANPPPConnection" }, services);
        }

        [Fact]
        public void IndexOutOfBoundIsAlsoDefinitive()
        {
            int calls = 0;

            InternetGatewayDeviceException ex = Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, IpUrl, Soap, "GetGenericPortMappingEntry", (url, soap, fn, svc) =>
            {
                calls++;
                throw new InternetGatewayDeviceException(713, "index out of bound");
            }));

            Assert.Equal(713, ex.ErrorCode);
            Assert.Equal(1, calls);
        }

        [Fact]
        public void NonDefinitiveErrorFallsThroughToTheSecondService()
        {
            List<string> services = new List<string>();
            string secondSoap = null;

            using InternetGatewayDevice.UpnpResponse response = InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, IpUrl, Soap, "GetSpecificPortMappingEntry", (url, soap, fn, svc) =>
            {
                services.Add(svc);

                if (svc == "WANPPPConnection")
                    throw new InternetGatewayDeviceException(401, "invalid action");

                secondSoap = soap;
                return Ok();
            });

            Assert.NotNull(response);
            Assert.Equal(new[] { "WANPPPConnection", "WANIPConnection" }, services);
            Assert.Contains("service:WANIPConnection:1", secondSoap);
        }

        [Fact]
        public void ErrorCodeFromTheSecondServiceIsPreservedWhenWrapping()
        {
            InternetGatewayDeviceException ex = Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, IpUrl, Soap, "GetSpecificPortMappingEntry", (url, soap, fn, svc) =>
            {
                if (svc == "WANPPPConnection")
                    throw new InternetGatewayDeviceException("http error");

                throw new InternetGatewayDeviceException(714, "no such entry");
            }));

            Assert.Equal(714, ex.ErrorCode);
            Assert.NotNull(ex.InnerException);
        }

        [Fact]
        public void ErrorCodeFromTheFirstServiceIsPreservedWhenTheSecondHasNone()
        {
            InternetGatewayDeviceException ex = Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, IpUrl, Soap, "AddPortMapping", (url, soap, fn, svc) =>
            {
                if (svc == "WANPPPConnection")
                    throw new InternetGatewayDeviceException(718, "conflict");

                throw new InternetGatewayDeviceException("http error");
            }));

            Assert.Equal(718, ex.ErrorCode);
        }

        [Fact]
        public void SingleServiceErrorIsRethrownUnchanged()
        {
            InternetGatewayDeviceException original = new InternetGatewayDeviceException(718, "conflict");

            InternetGatewayDeviceException ex = Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(PppUrl, null, Soap, "AddPortMapping", (url, soap, fn, svc) => throw original));

            Assert.Same(original, ex);
        }

        [Fact]
        public void NoControlUrlThrows()
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.SOAPRequestWithFallback(null, null, Soap, "AddPortMapping", (url, soap, fn, svc) => Ok()));
        }

        [Fact]
        public void IpServiceIsUsedWhenOnlyItIsAvailable()
        {
            using InternetGatewayDevice.UpnpResponse response = InternetGatewayDevice.SOAPRequestWithFallback(null, IpUrl, Soap, "AddPortMapping", (url, soap, fn, svc) =>
            {
                Assert.Equal("WANIPConnection", svc);
                return Ok();
            });

            Assert.Equal(200, response.StatusCode);
        }
    }
}
