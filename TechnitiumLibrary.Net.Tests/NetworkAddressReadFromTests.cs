using System.IO;
using System.Net;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetworkAddressReadFromTests
    {
        [Fact]
        public void InvalidPrefixThrowsInvalidDataException()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                IPAddress.Parse("192.0.2.1").WriteTo(stream);
                stream.WriteByte(64); // invalid for IPv4
                stream.Position = 0;

                Assert.Throws<InvalidDataException>(() => NetworkAddress.ReadFrom(stream));
            }
        }
    }
}
