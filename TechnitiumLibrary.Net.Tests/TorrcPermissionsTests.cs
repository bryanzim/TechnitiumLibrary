using System;
using System.IO;
using TechnitiumLibrary.Net.Tor;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TorrcPermissionsTests
    {
        [Fact]
        public void WritePrivateConfigFileCreatesTheFile()
        {
            string path = Path.Combine(Path.GetTempPath(), "technitium-torrc-" + Guid.NewGuid().ToString("N"));
            try
            {
                TorController.WritePrivateConfigFile(path, "SocksPort 9050\n");
                Assert.Equal("SocksPort 9050\n", File.ReadAllText(path));

                if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
                {
                    var mode = File.GetUnixFileMode(path);
                    Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode & (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite));
                }
            }
            finally
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
        }

        [Fact]
        public void WritePrivateConfigFileOnWindowsIsOwnerOnlyAndNotInherited()
        {
            if (!OperatingSystem.IsWindows())
                return;

            string path = Path.Combine(Path.GetTempPath(), "technitium-torrc-" + Guid.NewGuid().ToString("N"));
            try
            {
                TorController.WritePrivateConfigFile(path, "HashedControlPassword 16:00\n");
                Assert.Equal("HashedControlPassword 16:00\n", File.ReadAllText(path));

                AssertOwnerOnlyAcl(path);

                // an existing (even permissive) leftover file is replaced, not reused
                File.Delete(path);
                File.WriteAllText(path, "old");
                TorController.WritePrivateConfigFile(path, "new");
                Assert.Equal("new", File.ReadAllText(path));
                AssertOwnerOnlyAcl(path);
            }
            finally
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
        }

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        private static void AssertOwnerOnlyAcl(string path)
        {
            var security = new FileInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);

            var me = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            var rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));

            Assert.NotEmpty(rules);
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in rules)
                Assert.Equal(me, rule.IdentityReference);
        }

        [Fact]
        public void IsRunningIsFalseBeforeStartAndSafeAfterDispose()
        {
            using (TorController tor = new TorController(Environment.ProcessPath))
            {
                Assert.False(tor.IsRunning);
                tor.Dispose();
                Assert.False(tor.IsRunning);
            }
        }    }
}
