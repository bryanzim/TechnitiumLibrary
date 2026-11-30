using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ServerErrorTextSanitizeTests
    {
        static byte[] ErrorPacket(byte[] message)
        {
            byte[] packet = new byte[8 + message.Length];
            packet[3] = 3;
            message.CopyTo(packet, 8);
            return packet;
        }

        [Fact]
        public void UdpTrackerErrorIsTruncatedAndControlStripped()
        {
            byte[] message = Encoding.ASCII.GetBytes("bad\r\nFAKE LOG LINE\u001b[31m\0" + new string('A', 600));
            byte[] packet = ErrorPacket(message);

            TrackerClientException ex = Assert.Throws<TrackerClientException>(() => UdpTrackerClient.ThrowIfTrackerError(packet, packet.Length));

            Assert.True(ex.Message.Length <= 256);
            Assert.StartsWith("bad  FAKE LOG LINE", ex.Message);
            foreach (char c in ex.Message)
                Assert.False((c < 0x20) || (c == 0x7F), "control character 0x" + ((int)c).ToString("X2"));
        }

        [Fact]
        public void UdpTrackerErrorWithOnlyControlCharactersFallsBackToTheDefaultText()
        {
            byte[] packet = ErrorPacket(new byte[] { 0x0D, 0x0A, 0x00 });

            TrackerClientException ex = Assert.Throws<TrackerClientException>(() => UdpTrackerClient.ThrowIfTrackerError(packet, packet.Length));

            Assert.Equal("Tracker returned an error.", ex.Message);
        }

        [Fact]
        public void UdpTrackerErrorWithoutTextUsesTheDefaultText()
        {
            byte[] packet = ErrorPacket(Array.Empty<byte>());

            TrackerClientException ex = Assert.Throws<TrackerClientException>(() => UdpTrackerClient.ThrowIfTrackerError(packet, packet.Length));

            Assert.Equal("Tracker returned an error.", ex.Message);
        }

        [Fact]
        public void UdpTrackerErrorOnlyReadsTheReceivedLength()
        {
            byte[] message = Encoding.ASCII.GetBytes("short" + new string('Z', 100));
            byte[] packet = ErrorPacket(message);

            TrackerClientException ex = Assert.Throws<TrackerClientException>(() => UdpTrackerClient.ThrowIfTrackerError(packet, 8 + 5));

            Assert.Equal("short", ex.Message);
        }

        [Fact]
        public void Pop3ServerTextIsTruncatedAndControlStripped()
        {
            string text = Pop3Client.FormatServerText("locked\u001b[2J\0\tnow" + new string('B', 600));

            Assert.True(text.Length <= 256);
            Assert.StartsWith("locked [2J  now", text);
            foreach (char c in text)
                Assert.False((c < 0x20) || (c == 0x7F));

            Assert.Equal("", Pop3Client.FormatServerText(null));
            Assert.Equal("mailbox locked", Pop3Client.FormatServerText("mailbox locked"));
        }

        [Fact]
        public async Task Pop3ErrorGreetingIsSanitizedInTheException()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    {
                        byte[] line = Encoding.ASCII.GetBytes("-ERR denied\u001b[31m forged\a" + new string('C', 600) + "\r\n");
                        await client.GetStream().WriteAsync(line);
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", false, false, false))
                {
                    Pop3Exception ex = Assert.Throws<Pop3Exception>(() => pop.Connect());

                    Assert.StartsWith("Server returned: denied [31m forged ", ex.Message);
                    Assert.True(ex.Message.Length <= "Server returned: ".Length + 256);
                    foreach (char c in ex.Message)
                        Assert.False((c < 0x20) || (c == 0x7F));
                }

                await server;
            }
        }
    }
}
