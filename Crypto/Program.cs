namespace Crypto;

class Program
{
    static async Task Main()
    {
        _ = Task.Run(() => new OnionNode(5001).StartAsync());
        _ = Task.Run(() => new OnionNode(5002).StartAsync());
        _ = Task.Run(() => new OnionNode(5003).StartAsync());

        await Task.Delay(500);

        var c = new OnionClient();
        try
        {
            await c.Connect();
            await c.Send("Pupupu");
        }
        catch (Exception e)
        {
            Console.WriteLine("ОШИБКА: " + e.Message);
        }

        Console.ReadLine();
    }
}