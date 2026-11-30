using System;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DomainEndPointSetterTests
    {
        [Fact]
        public void ConstructorAndSettersRejectInvalidPortsAndIpLiterals()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new DomainEndPoint("example.com", 70000));
            Assert.Throws<ArgumentOutOfRangeException>(() => new DomainEndPoint("example.com", -1));

            DomainEndPoint ep = new DomainEndPoint("example.com", 443);
            Assert.Throws<ArgumentException>(() => ep.Address = "127.0.0.1");
            Assert.Throws<ArgumentOutOfRangeException>(() => ep.Port = 70000);

            ep.Address = "mail.example.com";
            ep.Port = 25;
            Assert.Equal("mail.example.com", ep.Address);
            Assert.Equal(25, ep.Port);
        }
    }
}
