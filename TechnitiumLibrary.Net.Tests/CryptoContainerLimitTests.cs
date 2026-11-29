using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CryptoContainerLimitTests
    {
        const int MaxCipherTextLength = 16 * 1024 * 1024;

        [Fact]
        public void OversizedClaimedCiphertextIsRejectedWithoutReadingIt()
        {
            byte[] header = Version3Header();

            using (ClaimedCiphertextStream stream = new ClaimedCiphertextStream(header, MaxCipherTextLength, true))
            {
                InvalidCryptoContainerException error = Assert.Throws<InvalidCryptoContainerException>(() => new CertificateStore(stream, "correct horse"));
                Assert.Contains("maximum", error.Message);
                Assert.False(stream.ReadPastHeader);
                Assert.Equal(header.Length, stream.BytesRead);
            }
        }

        [Fact]
        public void NonSeekableOversizedCiphertextIsRejectedAtTheCap()
        {
            byte[] header = Version3Header();

            using (ClaimedCiphertextStream stream = new ClaimedCiphertextStream(header, MaxCipherTextLength, false))
            {
                InvalidCryptoContainerException error = Assert.Throws<InvalidCryptoContainerException>(() => new CertificateStore(stream, "correct horse"));
                Assert.Contains("maximum", error.Message);
                Assert.InRange(stream.BytesRead, header.Length + (long)MaxCipherTextLength, header.Length + (long)MaxCipherTextLength + 1);
            }
        }

        [Fact]
        public void EncryptedWriteToRejectsANonSeekableStream()
        {
            using (CertificateStore store = CreateStore("correct horse"))
            using (MemoryStream inner = new MemoryStream())
            using (ForwardOnlyWriteStream stream = new ForwardOnlyWriteStream(inner))
            {
                Assert.Throws<NotSupportedException>(() => store.WriteTo(stream));
                Assert.Equal(0, inner.Length);
            }
        }

        static byte[] Version3Header()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                stream.Write(Encoding.ASCII.GetBytes("CC"), 0, 2);
                stream.WriteByte(3);
                stream.WriteByte(1);
                stream.WriteByte(32);
                stream.WriteByte(16);
                stream.Write(new byte[16], 0, 16);
                stream.WriteByte(16);
                stream.Write(new byte[16], 0, 16);
                stream.WriteByte(32);
                stream.Write(new byte[32], 0, 32);
                return stream.ToArray();
            }
        }

        static CertificateStore CreateStore(string password)
        {
            AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            Certificate certificate = new Certificate(
                CertificateType.User,
                "container-1",
                new CertificateProfile("Container Test"),
                CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                key.GetPublicKey());

            return new CertificateStore(certificate, key, password);
        }

        sealed class ClaimedCiphertextStream : Stream
        {
            readonly byte[] _header;
            readonly int _maxCipherText;
            readonly bool _seekable;
            long _position;
            long _bytesRead;

            public ClaimedCiphertextStream(byte[] header, int maxCipherText, bool seekable)
            {
                _header = header;
                _maxCipherText = maxCipherText;
                _seekable = seekable;
            }

            public long BytesRead
            { get { return _bytesRead; } }

            public bool ReadPastHeader
            { get; private set; }

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return _seekable; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            {
                get
                {
                    if (!_seekable)
                        throw new NotSupportedException();

                    return _header.Length + (long)_maxCipherText + 1;
                }
            }

            public override long Position
            {
                get
                {
                    if (!_seekable)
                        throw new NotSupportedException();

                    return _position;
                }
                set
                {
                    if (!_seekable)
                        throw new NotSupportedException();

                    _position = value;
                }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_position < _header.Length)
                {
                    int available = _header.Length - (int)_position;
                    int n = Math.Min(count, available);
                    Buffer.BlockCopy(_header, (int)_position, buffer, offset, n);
                    _position += n;
                    _bytesRead += n;
                    return n;
                }

                if (_seekable)
                {
                    ReadPastHeader = true;
                    throw new InvalidOperationException("Ciphertext was read.");
                }

                long cipherRead = _position - _header.Length;
                long room = (long)_maxCipherText + 1 - cipherRead;
                if (room <= 0)
                    throw new InvalidOperationException("Ciphertext read passed the cap.");

                int take = (int)Math.Min(count, room);
                Array.Clear(buffer, offset, take);
                _position += take;
                _bytesRead += take;
                ReadPastHeader = true;
                return take;
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                if (!_seekable)
                    throw new NotSupportedException();

                if (origin == SeekOrigin.Begin)
                    _position = offset;
                else if (origin == SeekOrigin.Current)
                    _position += offset;
                else
                    _position = Length + offset;

                return _position;
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }

        sealed class ForwardOnlyWriteStream : Stream
        {
            readonly Stream _inner;

            public ForwardOnlyWriteStream(Stream inner)
            {
                _inner = inner;
            }

            public override bool CanRead
            { get { return false; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return true; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            {
                _inner.Flush();
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                _inner.Write(buffer, offset, count);
            }
        }
    }
}
