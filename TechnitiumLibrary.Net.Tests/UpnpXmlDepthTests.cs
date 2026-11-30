using System.IO;
using System.Text;
using System.Xml;
using TechnitiumLibrary.Net.UPnP;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpXmlDepthTests
    {
        [Fact]
        public void DeeplyNestedXmlIsRejected()
        {
            StringBuilder xml = new StringBuilder();
            xml.Append("<root>");
            for (int i = 0; i < InternetGatewayDevice.MaxXmlDepth + 8; i++)
                xml.Append("<a>");
            for (int i = 0; i < InternetGatewayDevice.MaxXmlDepth + 8; i++)
                xml.Append("</a>");
            xml.Append("</root>");

            using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml.ToString())))
            {
                Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.LoadXmlDocument(stream));
            }
        }

        [Fact]
        public void ReadXmlNodeTextDoesNotRecurseIntoElementChildren()
        {
            XmlDocument document = new XmlDocument();
            document.LoadXml("<errorDescription>plain<nested>deep</nested></errorDescription>");

            Assert.Equal("plain", InternetGatewayDevice.ReadXmlNodeText(document.DocumentElement));
        }
    }
}
