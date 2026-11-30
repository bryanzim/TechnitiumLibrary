using System.IO;
using System.Text;
using System.Xml;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpXmlDocumentTests
    {
        [Fact]
        public void PlainXmlLoadsNormally()
        {
            byte[] xml = Encoding.UTF8.GetBytes("<root><deviceType>InternetGatewayDevice</deviceType></root>");

            using (MemoryStream stream = new MemoryStream(xml))
            {
                XmlDocument document = InternetGatewayDevice.LoadXmlDocument(stream);
                Assert.Equal("InternetGatewayDevice", document.SelectSingleNode("//deviceType")!.InnerText);
            }
        }

        [Fact]
        public void ADocumentTypeDeclarationIsRejected()
        {
            string xml = "<!DOCTYPE x [<!ENTITY a \"aaaaaaaaaa\">]><x>&a;</x>";

            using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml)))
            {
                Assert.ThrowsAny<XmlException>(() => InternetGatewayDevice.LoadXmlDocument(stream));
            }
        }
    }
}
