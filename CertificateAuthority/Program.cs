using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace CertificateAuthority
{
    class Program
    {
        private static CA? ca;
        private static HttpListener? listener;
        private static bool running = false;

        static async Task Main(string[] args)
        {
            ca = new CA();
            
            listener = new HttpListener();
            listener.Prefixes.Add("http://localhost:8080/");
            listener.Start();
            running = true;

            _ = Task.Run(async () =>
            {
                while (running)
                {
                    try
                    {
                        var context = await listener.GetContextAsync();
                        _ = Task.Run(() => HandleRequest(context));
                    }
                    catch { break; }
                }
            });

            Console.CancelKeyPress += (s, e) =>
            {
                e.Cancel = true;
                running = false;
                listener?.Stop();
                ca?.Stop();
                Environment.Exit(0);
            };

            while (running) await Task.Delay(1000);
        }

        static async void HandleRequest(HttpListenerContext context)
        {
            var request = context.Request;
            var response = context.Response;

            try
            {
                if (request.HttpMethod == "GET" && request.Url?.AbsolutePath == "/")
                {
                    SendResponse(response, GetHTML(), "text/html; charset=utf-8");
                }
                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/start")
                {
                    ca?.Start();
                    SendResponse(response, "{\"status\":\"started\"}", "application/json; charset=utf-8");
                }
                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/stop")
                {
                    ca?.Stop();
                    SendResponse(response, "{\"status\":\"stopped\"}", "application/json; charset=utf-8");
                }
                else if (request.HttpMethod == "GET" && request.Url?.AbsolutePath == "/logs")
                {
                    var logs = ca?.GetLogs() ?? new List<string>();
                    var json = "{\"logs\":[" + string.Join(",", logs.Select(l => $"\"{l.Replace("\"", "\\\"")}\"")) + "]}";
                    SendResponse(response, json, "application/json; charset=utf-8");
                }
                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/setport")
                {
                    using var reader = new System.IO.StreamReader(request.InputStream);
                    var body = await reader.ReadToEndAsync();
                    var data = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(body);
                    if (data != null && data.ContainsKey("port") && !string.IsNullOrEmpty(data["port"]))
                    {
                        if (int.TryParse(data["port"], out int port))
                        {
                            ca?.SetPort(port);
                            SendResponse(response, "{\"status\":\"ok\"}", "application/json; charset=utf-8");
                        }
                        else
                        {
                            response.StatusCode = 400;
                            response.Close();
                        }
                    }
                    else
                    {
                        response.StatusCode = 400;
                        response.Close();
                    }
                }
                else
                {
                    response.StatusCode = 404;
                    response.Close();
                }
            }
            catch
            {
                response.StatusCode = 500;
                response.Close();
            }
        }

        static void SendResponse(HttpListenerResponse response, string content, string contentType)
        {
            response.ContentType = contentType;
            var buffer = Encoding.UTF8.GetBytes(content);
            response.ContentLength64 = buffer.Length;
            response.OutputStream.Write(buffer, 0, buffer.Length);
            response.Close();
        }

        static string GetHTML()
        {
            return @"<!DOCTYPE html>
<html>
<head>
    <title>CA</title>
    <meta charset='utf-8'>
    <style>
        body { font-family: Arial; margin: 20px; }
        button { padding: 10px 20px; margin: 5px; cursor: pointer; }
        #btnStart { background: #4CAF50; color: white; border: none; }
        #btnStop { background: #f44336; color: white; border: none; }
        button:disabled { opacity: 0.5; }
        #logs { background: #000; color: #0f0; padding: 10px; font-family: monospace; height: 400px; overflow-y: auto; white-space: pre-wrap; }
    </style>
</head>
<body>
    <h1>CA</h1>
    <div id='status'>Durum: Hazır</div>
    <button id='btnStart' onclick='startCA()'>Başlat</button>
    <button id='btnStop' onclick='stopCA()' disabled>Durdur</button>
    <h3>Loglar</h3>
    <div id='logs'></div>
    <script>
        let logInterval;
        function startCA() {
            fetch('/start', {method: 'POST'}).then(() => {
                document.getElementById('status').textContent = 'Durum: Çalışıyor';
                document.getElementById('btnStart').disabled = true;
                document.getElementById('btnStop').disabled = false;
                logInterval = setInterval(() => {
                    fetch('/logs').then(r => r.json()).then(data => {
                        document.getElementById('logs').textContent = data.logs.join('\n');
                        document.getElementById('logs').scrollTop = document.getElementById('logs').scrollHeight;
                    });
                }, 500);
            });
        }
        function stopCA() {
            fetch('/stop', {method: 'POST'}).then(() => {
                document.getElementById('status').textContent = 'Durum: Durduruldu';
                document.getElementById('btnStart').disabled = false;
                document.getElementById('btnStop').disabled = true;
                clearInterval(logInterval);
            });
        }
    </script>
</body>
</html>";
        }
    }
}
