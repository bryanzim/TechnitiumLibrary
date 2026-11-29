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
    }
}
