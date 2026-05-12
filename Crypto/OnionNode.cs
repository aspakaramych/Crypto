using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Crypto;

public class OnionNode
{
    private readonly int _port;
    public OnionNode(int port) => _port = port;

    public async Task StartAsync()
    {
        var listener = new TcpListener(IPAddress.Any, _port);
        listener.Start();
        while (true)
        {
            var client = await listener.AcceptTcpClientAsync();
            _ = Handle(client);
        }
    }

    private async Task Handle(TcpClient client)
    {
        using var stream = client.GetStream();
        using var crypto = new CryptoCore();
        TcpClient next = null;

        try
        {
            var pub = await ReadNext(stream);
            await WriteNext(stream, crypto.PublicKey);
            crypto.DeriveKey(pub);
            Console.WriteLine($"[Узел {_port}] Сессионный ключ согласован с предыдущим узлом");

            while (client.Connected)
            {
                var data = await ReadNext(stream);
                var dec = crypto.Decrypt(data);

                if (dec[0] == 0x01)
                {
                    int len = BitConverter.ToInt32(dec, 1);
                    var addr = Encoding.UTF8.GetString(dec, 5, len);
                    var payload = dec.Skip(5 + len).ToArray();

                    Console.WriteLine($"[Узел {_port}] Маршрутизация пакета на {addr}");
                    if (next == null) next = new TcpClient(addr.Split(':')[0], int.Parse(addr.Split(':')[1]));
                    await WriteNext(next.GetStream(), payload);
                    var resp = await ReadNext(next.GetStream());
                    await WriteNext(stream, crypto.Encrypt(resp));
                }
                else
                {
                    Console.WriteLine($"[Узел {_port}] Конечное сообщение: " + Encoding.UTF8.GetString(dec.Skip(1).ToArray()));
                }
            }
        }
        catch
        {
        }
        finally
        {
            next?.Dispose();
            client.Dispose();
        }
    }

    public static async Task WriteNext(Stream s, byte[] d)
    {
        await s.WriteAsync(BitConverter.GetBytes(d.Length), 0, 4);
        await s.WriteAsync(d, 0, d.Length);
    }

    public static async Task<byte[]> ReadNext(Stream s)
    {
        byte[] lB = new byte[4];
        int r = await s.ReadAsync(lB, 0, 4);
        if (r < 4) throw new Exception("EOF");
        byte[] d = new byte[BitConverter.ToInt32(lB, 0)];
        int t = 0;
        while (t < d.Length) t += await s.ReadAsync(d, t, d.Length - t);
        return d;
    }
}