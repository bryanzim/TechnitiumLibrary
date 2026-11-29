using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CryptoContainerSaveAsTests : IDisposable
    {
        readonly string _directory;

        public CryptoContainerSaveAsTests()
        {
            _directory = Path.Combine(Path.GetTempPath(), "cc-saveas-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_directory);
        }

        public void Dispose()
        {
            Directory.Delete(_directory, true);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("correct horse")]
        public void SaveAsCreatesANewFileThatLoadsBack(string password)
        {
            string path = Path.Combine(_directory, "new.cc");

            using (PayloadContainer container = Create("payload-one", password))
                container.SaveAs(path);

            using (PayloadContainer loaded = PayloadContainer.Load(path, password))
                Assert.Equal("payload-one", loaded.Payload);

            Assert.Equal(new[] { path }, Directory.GetFileSystemEntries(_directory));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("correct horse")]
        public void SaveAsReplacesAnExistingFile(string password)
        {
            string path = Path.Combine(_directory, "existing.cc");

            using (PayloadContainer first = Create("old", password))
                first.SaveAs(path);

            using (PayloadContainer second = Create("new", password))
                second.SaveAs(path);

            using (PayloadContainer loaded = PayloadContainer.Load(path, password))
                Assert.Equal("new", loaded.Payload);

            Assert.Single(Directory.GetFileSystemEntries(_directory));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("correct horse")]
        public void AFailedSaveLeavesTheExistingFileIntactAndNoTemporaryFile(string password)
        {
            string path = Path.Combine(_directory, "keep.cc");

            using (PayloadContainer good = Create("keep-me", password))
                good.SaveAs(path);

            byte[] before = File.ReadAllBytes(path);

            using (PayloadContainer failing = Create("lost", password))
            {
                failing.FailWrite = true;
                Assert.Throws<InvalidOperationException>(() => failing.SaveAs(path));
            }

            Assert.Equal(before, File.ReadAllBytes(path));
            Assert.Equal(new[] { path }, Directory.GetFileSystemEntries(_directory));
        }

        [Fact]
        public void AFailedFirstSaveCreatesNothing()
        {
            string path = Path.Combine(_directory, "never.cc");

            using (PayloadContainer failing = Create("lost", "correct horse"))
            {
                failing.FailWrite = true;
                Assert.Throws<InvalidOperationException>(() => failing.SaveAs(path));
            }

            Assert.Empty(Directory.GetFileSystemEntries(_directory));
        }

        [Fact]
        public void TheTempFileModeDefaultsToOwnerReadWriteAndKeepsAnExistingMode()
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, CryptoContainer.SelectTempFileMode(null));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, CryptoContainer.SelectTempFileMode(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead));
        }

        [Fact]
        public void ANewContainerFileIsOwnerReadWriteOnlyOnUnix()
        {
            if (OperatingSystem.IsWindows())
                return;

            string path = Path.Combine(_directory, "private.cc");

            using (PayloadContainer container = Create("secret", "correct horse"))
                container.SaveAs(path);

            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }

        [Fact]
        public void ReplacingAContainerKeepsItsUnixModeOnUnix()
        {
            if (OperatingSystem.IsWindows())
                return;

            string path = Path.Combine(_directory, "shared.cc");

            using (PayloadContainer first = Create("old", null))
                first.SaveAs(path);

            UnixFileMode shared = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
            File.SetUnixFileMode(path, shared);

            using (PayloadContainer second = Create("new", null))
                second.SaveAs(path);

            Assert.Equal(shared, File.GetUnixFileMode(path));
            Assert.Single(Directory.GetFileSystemEntries(_directory));
        }
        static PayloadContainer Create(string payload, string password)
        {
            return password is null
                ? new PayloadContainer(payload)
                : new PayloadContainer(payload, password);
        }

        sealed class PayloadContainer : CryptoContainer
        {
            public string Payload { get; private set; } = "";

            public bool FailWrite { get; set; }

            public PayloadContainer(string payload)
            {
                Payload = payload;
            }

            public PayloadContainer(string payload, string password)
                : base(SymmetricEncryptionAlgorithm.Rijndael, 256, password)
            {
                Payload = payload;
            }

            PayloadContainer(string file, string password, bool load)
                : base(file, password)
            { }

            public static PayloadContainer Load(string file, string password)
            {
                return new PayloadContainer(file, password, true);
            }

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

                if (FailWrite)
                    throw new InvalidOperationException("simulated failure");
            }
        }
    }
}
