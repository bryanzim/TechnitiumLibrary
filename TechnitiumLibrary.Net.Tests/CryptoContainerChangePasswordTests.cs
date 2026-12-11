using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CryptoContainerChangePasswordTests
    {
        [Fact]
        public void ChangingThePasswordDisposesTheReplacedKeyMaterial()
        {
            using (PayloadContainer container = new PayloadContainer("secret", "old password"))
            {
                HMAC oldHmac = (HMAC)Field(container, "_hmac");
                object oldKdf = Field(container, "_kdf");
                Assert.NotNull(oldHmac);
                Assert.NotNull(oldKdf);

                container.ChangePassword("new password");

                Assert.Throws<ObjectDisposedException>(() => oldHmac.ComputeHash(new byte[1]));

                HMAC newHmac = (HMAC)Field(container, "_hmac");
                Assert.NotSame(oldHmac, newHmac);
                Assert.NotNull(newHmac.ComputeHash(new byte[1]));
                Assert.NotSame(oldKdf, Field(container, "_kdf"));

                using (MemoryStream stream = new MemoryStream())
                {
                    container.WriteTo(stream);

                    stream.Position = 0;
                    using (PayloadContainer loaded = new PayloadContainer(stream, "new password"))
                        Assert.Equal("secret", loaded.Payload);

                    stream.Position = 0;
                    Assert.Throws<CryptoException>(() => new PayloadContainer(stream, "old password"));
                }
            }
        }

        [Fact]
        public void RemovingThePasswordReleasesTheKeyMaterialAndWritesPlaintext()
        {
            using (PayloadContainer container = new PayloadContainer("secret", "old password"))
            {
                HMAC oldHmac = (HMAC)Field(container, "_hmac");

                container.ChangePassword(null);

                Assert.Throws<ObjectDisposedException>(() => oldHmac.ComputeHash(new byte[1]));
                Assert.Null(Field(container, "_hmac"));
                Assert.Null(Field(container, "_kdf"));
                Assert.Null(Field(container, "_containerKey"));

                using (MemoryStream stream = new MemoryStream())
                {
                    container.WriteTo(stream);
                    byte[] raw = stream.ToArray();
                    Assert.Equal(new byte[] { (byte)'C', (byte)'C', 0 }, new byte[] { raw[0], raw[1], raw[2] });

                    stream.Position = 0;
                    using (PayloadContainer loaded = new PayloadContainer(stream, null))
                        Assert.Equal("secret", loaded.Payload);
                }

                Assert.Throws<CryptoException>(() => container.ChangePassword(null));
            }
        }

        [Fact]
        public void AFailedSetPasswordKeepsThePreviousPassword()
        {
            using (PayloadContainer container = new PayloadContainer("secret", "old password"))
            {
                HMAC hmac = (HMAC)Field(container, "_hmac");

                Assert.Throws<ArgumentException>(() => container.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 256, ""));
                Assert.Throws<ArgumentOutOfRangeException>(() => container.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 64, "x"));

                Assert.Same(hmac, Field(container, "_hmac"));
                Assert.NotNull(hmac.ComputeHash(new byte[1]));

                using (MemoryStream stream = new MemoryStream())
                {
                    container.WriteTo(stream);
                    stream.Position = 0;

                    using (PayloadContainer loaded = new PayloadContainer(stream, "old password"))
                        Assert.Equal("secret", loaded.Payload);
                }
            }
        }

        [Fact]
        public void AWrongPasswordDisposesDerivedKeyMaterial()
        {
            byte[] encrypted;
            using (PayloadContainer container = new PayloadContainer("secret", "correct horse"))
            using (MemoryStream stream = new MemoryStream())
            {
                container.WriteTo(stream);
                encrypted = stream.ToArray();
            }

            using (MemoryStream stream = new MemoryStream(encrypted, false))
            {
                CryptoException error = Assert.Throws<CryptoException>(() => new PayloadContainer(stream, "wrong password"));
                Assert.Contains("password", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        static object Field(CryptoContainer container, string name)
        {
            FieldInfo field = typeof(CryptoContainer).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(field);
            return field.GetValue(container);
        }

        sealed class PayloadContainer : CryptoContainer
        {
            public string Payload { get; private set; } = "";

            public PayloadContainer(string payload, string password)
                : base(SymmetricEncryptionAlgorithm.Rijndael, 256, password)
            {
                Payload = payload;
            }

            public PayloadContainer(Stream s, string password)
                : base(s, password)
            { }

            protected override void ReadPlainTextFrom(Stream s)
            {
                using (BinaryReader reader = new BinaryReader(s, Encoding.UTF8, true))
                    Payload = reader.ReadString();
            }

            protected override void WritePlainTextTo(Stream s)
            {
                BinaryWriter writer = new BinaryWriter(s, Encoding.UTF8, true);
                writer.Write(Payload);
                writer.Flush();
            }
        }
    }
}
