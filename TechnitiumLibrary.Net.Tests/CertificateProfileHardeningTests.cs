using System;
using System.IO;
using System.Net.Mail;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateProfileHardeningTests
    {
        static byte[] Craft(CertificateProfileFlags flags, CertificateProfileFlags verified, params string[] fields)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(ms);
                bW.Write(Encoding.ASCII.GetBytes("CP"));
                bW.Write((byte)1);
                bW.Write((uint)flags);
                bW.Write((uint)verified);

                foreach (string field in fields)
                {
                    byte[] buffer = Encoding.UTF8.GetBytes(field);
                    bW.Write((byte)buffer.Length);
                    bW.Write(buffer);
                }

                return ms.ToArray();
            }
        }

        [Theory]
        [InlineData("Alice\r\nName (verified): Bob")]
        [InlineData("Alice\nBob")]
        [InlineData("Alice\rBob")]
        [InlineData("Alice\0Bob")]
        [InlineData("Alice\u2028Bob")]
        public void ConstructorRejectsControlCharactersInName(string name)
        {
            Assert.Throws<ArgumentException>(() => new CertificateProfile(name));
        }

        [Fact]
        public void ConstructorRejectsControlCharactersInEveryTextField()
        {
            Assert.Throws<ArgumentException>(() => new CertificateProfile(phoneNumber: "1\n2"));
            Assert.Throws<ArgumentException>(() => new CertificateProfile(streetAddress: "1\n2"));
            Assert.Throws<ArgumentException>(() => new CertificateProfile(city: "1\n2"));
            Assert.Throws<ArgumentException>(() => new CertificateProfile(state: "1\n2"));
            Assert.Throws<ArgumentException>(() => new CertificateProfile(country: "1\n2"));
            Assert.Throws<ArgumentException>(() => new CertificateProfile(postalCode: "1\n2"));
        }

        [Fact]
        public void ReaderRejectsControlCharactersInName()
        {
            byte[] data = Craft(CertificateProfileFlags.Name, CertificateProfileFlags.None, "Alice\r\nName (verified): Bob");

            Assert.Throws<CryptoException>(() => new CertificateProfile(new MemoryStream(data)));
        }

        [Fact]
        public void ReaderMasksVerifiedFlagsToExistingFields()
        {
            byte[] data = Craft(CertificateProfileFlags.Name, CertificateProfileFlags.All, "Alice");

            CertificateProfile profile = new CertificateProfile(new MemoryStream(data));

            Assert.Equal(CertificateProfileFlags.Name, profile.Verified);
            Assert.True(profile.IsFieldVerified(CertificateProfileFlags.Name));
            Assert.False(profile.IsFieldVerified(CertificateProfileFlags.Website));
        }

        [Theory]
        [InlineData("javascript:alert(1)")]
        [InlineData("file:///etc/passwd")]
        [InlineData("ftp://example.com/")]
        [InlineData("mailto:a@example.com")]
        public void ConstructorRejectsNonHttpWebsite(string url)
        {
            Assert.Throws<ArgumentException>(() => new CertificateProfile(website: new Uri(url)));
        }

        [Fact]
        public void ConstructorRejectsRelativeWebsite()
        {
            Assert.Throws<ArgumentException>(() => new CertificateProfile(website: new Uri("/relative", UriKind.Relative)));
        }

        [Theory]
        [InlineData("javascript:alert(1)")]
        [InlineData("file:///etc/passwd")]
        [InlineData("not a url")]
        public void ReaderRejectsNonHttpWebsite(string url)
        {
            byte[] data = Craft(CertificateProfileFlags.Website, CertificateProfileFlags.None, url);

            Assert.Throws<CryptoException>(() => new CertificateProfile(new MemoryStream(data)));
        }

        [Fact]
        public void ValidProfileRoundTrips()
        {
            CertificateProfile profile = new CertificateProfile("Alice Example", CertificateProfileType.Individual, new MailAddress("alice@example.com"), new Uri("https://example.com/"), "+1 555 0100", "1 Main St", "Town", "State", "US", "12345", CertificateProfileFlags.Name | CertificateProfileFlags.Website);

            using (MemoryStream ms = new MemoryStream())
            {
                profile.WriteTo(ms);
                ms.Position = 0;

                Assert.Equal(profile, new CertificateProfile(ms));
            }
        }
    }
}
