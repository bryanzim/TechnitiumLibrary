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

        [Fact]
        public void ANewContainerFileIsOwnerOnlyOnWindows()
        {
            if (!OperatingSystem.IsWindows())
                return;

            string path = Path.Combine(_directory, "private-win.cc");

            using (PayloadContainer container = Create("secret", "correct horse"))
                container.SaveAs(path);

            AssertOwnerOnlyAcl(path);

            using (PayloadContainer loaded = PayloadContainer.Load(path, "correct horse"))
                Assert.Equal("secret", loaded.Payload);
        }

        [Fact]
        public void ReplacingAnExistingFileKeepsItsWindowsAcl()
        {
            if (!OperatingSystem.IsWindows())
                return;

            string path = Path.Combine(_directory, "upgrade-win.cc");
            File.WriteAllText(path, "not-a-container");

            FileInfo info = new FileInfo(path);
            System.Security.AccessControl.FileSecurity security = info.GetAccessControl();
            var users = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                users,
                System.Security.AccessControl.FileSystemRights.ReadAndExecute,
                System.Security.AccessControl.AccessControlType.Allow));
            info.SetAccessControl(security);

            using (PayloadContainer container = Create("new", "correct horse"))
                container.SaveAs(path);

            using (PayloadContainer loaded = PayloadContainer.Load(path, "correct horse"))
                Assert.Equal("new", loaded.Payload);

            bool foundUsers = false;
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (rule.IdentityReference.Equals(users))
                    foundUsers = true;
            }

            Assert.True(foundUsers);
        }

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        static void AssertOwnerOnlyAcl(string path)
        {
            System.Security.AccessControl.FileSecurity security = new FileInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);

            System.Security.Principal.SecurityIdentifier me = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            Assert.NotNull(me);

            System.Security.AccessControl.AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
            Assert.NotEmpty(rules);
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in rules)
                Assert.Equal(me, rule.IdentityReference);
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
