using System.Net.Sockets;
using System.Text;

namespace Crypto;

public class OnionClient
{
    private List<CryptoCore> _layers = new();
    private NetworkStream _stream;
    private List<string> _availableNodes = new();

    public async Task Connect()
    {
        _availableNodes = await FindAvailableNodes();
        if (_availableNodes.Count < 3) throw new Exception("Недостаточно доступных узлов");

        Console.WriteLine($"[Клиент] Найдено узлов: {string.Join(", ", _availableNodes)}");
        Console.WriteLine($"[Клиент] Выбран маршрут: {string.Join(" -> ", _availableNodes)}");
        Console.WriteLine();

        _stream = (new TcpClient(_availableNodes[0].Split(':')[0], int.Parse(_availableNodes[0].Split(':')[1])))
            .GetStream();

        for (int i = 0; i < 3; i++)
        {
            var crypto = new CryptoCore();
            byte[] pkt = crypto.PublicKey;
            for (int j = i - 1; j >= 0; j--) pkt = Wrap(_availableNodes[i], pkt, _layers[j]);

            await OnionNode.WriteNext(_stream, pkt);
            var resp = await OnionNode.ReadNext(_stream);

            for (int j = 0; j < i; j++) resp = _layers[j].Decrypt(resp);
            crypto.DeriveKey(resp);
            _layers.Add(crypto);
            Console.WriteLine($"[Клиент] Слой {i + 1}: соединение с {_availableNodes[i]} установлено");
        }
    }

    private async Task<List<string>> FindAvailableNodes()
    {
        var available = new List<string>();
        for (int port = 5001; port <= 5010; port++)
        {
            try
            {
                using var client = new TcpClient();
                var connectTask = client.ConnectAsync("127.0.0.1", port);
                if (await Task.WhenAny(connectTask, Task.Delay(100)) == connectTask)
                {
                    available.Add($"127.0.0.1:{port}");
                    client.Close();
                    if (available.Count >= 3) break;
                }
            }
            catch
            {
            }
        }

        return available;
    }

    private byte[] Wrap(string addr, byte[] data, CryptoCore layer)
    {
        var aB = Encoding.UTF8.GetBytes(addr);
        var p = new byte[5 + aB.Length + data.Length];
        p[0] = 0x01;
        BitConverter.GetBytes(aB.Length).CopyTo(p, 1);
        aB.CopyTo(p, 5);
        data.CopyTo(p, 5 + aB.Length);
        return layer.Encrypt(p);
    }

    public async Task Send(string msg)
    {
        Console.WriteLine($"[Клиент] Шифрование сообщения слоями...");
        var p = new byte[] { 0x02 }.Concat(Encoding.UTF8.GetBytes(msg)).ToArray();
        for (int i = _layers.Count - 1; i >= 0; i--)
        {
            if (i < _layers.Count - 1)
            {
                var a = Encoding.UTF8.GetBytes("x");
                p = new byte[] { 0x01 }.Concat(BitConverter.GetBytes(a.Length)).Concat(a).Concat(p).ToArray();
            }

            p = _layers[i].Encrypt(p);
            Console.WriteLine($"[Клиент] Слой {i + 1}: шифрование выполнено (размер: {p.Length} байт)");
        }

        Console.WriteLine($"[Клиент] Отправка зашифрованного пакета в сеть...");
        await OnionNode.WriteNext(_stream, p);
    }
}