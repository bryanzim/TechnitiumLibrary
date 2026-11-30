using System;
using System.Net;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpLocalHostNameTests
    {
        [Fact]
        public void LocalHostNameRejectsLineBreaksAndNonAscii()
        {
            Assert.Throws<ArgumentException>(() => SmtpClientEx.ValidateLocalHostName("host\rname"));
            Assert.Throws<ArgumentException>(() => SmtpClientEx.ValidateLocalHostName("host\nname"));
            Assert.Throws<ArgumentException>(() => SmtpClientEx.ValidateLocalHostName("host name"));
            Assert.Throws<ArgumentException>(() => SmtpClientEx.ValidateLocalHostName("hôte"));
            SmtpClientEx.ValidateLocalHostName("mail.example");
        }

        [Fact]
        public void DirectDeliveryRejectsPrivateAndLoopbackHosts()
        {
            Assert.False(SmtpClientEx.IsAllowedMailExchangerHost("127.0.0.1"));
            Assert.False(SmtpClientEx.IsAllowedMailExchangerHost("10.0.0.1"));
            Assert.False(SmtpClientEx.IsAllowedMailExchangerHost("localhost"));
            Assert.False(SmtpClientEx.IsAllowedMailExchangerHost("app.localhost."));
            Assert.True(SmtpClientEx.IsAllowedMailExchangerHost("mail.example"));
            Assert.True(SmtpClientEx.IsAllowedMailExchangerHost(IPAddress.Parse("8.8.8.8").ToString()));
            Assert.False(SmtpClientEx.IsAllowedMailExchangerHost(IPAddress.Parse("203.0.113.9").ToString()));
        }
    }
}
