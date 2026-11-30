using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3CloseDisposesStreamsTests
    {
        static object GetField(Pop3Client client, string name)
        {
            return typeof(Pop3Client).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(client);
        }

        [Fact]
        public async Task CloseDisposesTheReaderAndWriterAndTheSocket()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                    {
                        await writer.WriteLineAsync("+OK POP3");
                        await reader.ReadLineAsync(); //USER
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync(); //PASS
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync(); //QUIT
                        await writer.WriteLineAsync("+OK bye");
                    }
                });

                Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", false, false, false);
                pop.Connect();

                StreamWriter writer1 = (StreamWriter)GetField(pop, "_sW");
                StreamReader reader1 = (StreamReader)GetField(pop, "_sR");
                Assert.NotNull(writer1);
                Assert.NotNull(reader1);

                pop.Close();

                //disposed writer/reader refuse further use and the fields no longer reference them
                Assert.Throws<ObjectDisposedException>(() => writer1.Write("x"));
                Assert.Throws<ObjectDisposedException>(() => reader1.Peek());
                Assert.Null(GetField(pop, "_sW"));
                Assert.Null(GetField(pop, "_sR"));
                Assert.Null(GetField(pop, "_sock"));

                //Close and Dispose stay safe to repeat
                pop.Close();
                pop.Dispose();

                await server;
            }
        }

        [Fact]
        public void CloseWithoutAConnectionIsANoOp()
        {
            Pop3Client pop = new Pop3Client("127.0.0.1", 110, "user", "pass", false, false, false);

            pop.Close();
            pop.Dispose();
        }
    }
}
