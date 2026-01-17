using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace Client2
{

    class Program
    {
        private static Client2App? app;
        private static HttpListener? listener;
        private static bool running = false;

        static async Task Main(string[] args)
        {
            app = new Client2App();
            listener = new HttpListener();
            listener.Prefixes.Add("http://localhost:8082/");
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

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/getcert")
                {
                    _ = Task.Run(async () => await app!.GetCert());
                    SendResponse(response, "{\"status\":\"ok\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/listen")
                {
                    app?.StartListen();
                    SendResponse(response, "{\"status\":\"listening\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/stoplisten")
                {
                    app?.StopListen();
                    SendResponse(response, "{\"status\":\"stopped\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/sendcert")
                {
                    _ = Task.Run(async () => await app!.SendCert());
                    SendResponse(response, "{\"status\":\"ok\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/masterkey")
                {

                    SendResponse(response, "{\"status\":\"info\",\"message\":\"Client2 is Responder B. Master key exchange is initiated by Client1.\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/sessionkey")
                {

                    SendResponse(response, "{\"status\":\"info\",\"message\":\"Client2 is Responder B. Session key exchange is initiated by Client1.\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "GET" && request.Url?.AbsolutePath == "/logs")
                {
                    var logs = app?.GetLogs() ?? new List<string>();
                    var json = "{\"logs\":[" + string.Join(",", logs.Select(l => $"\"{l.Replace("\"", "\\\"")}\"")) + "]}";
                    SendResponse(response, json, "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/setaddress")
                {
                    using var reader = new System.IO.StreamReader(request.InputStream);
                    var body = await reader.ReadToEndAsync();
                    var data = JsonSerializer.Deserialize<Dictionary<string, string>>(body);
                    if (data != null)
                    {
                        if (data.ContainsKey("caIP") && data.ContainsKey("caPort") && !string.IsNullOrEmpty(data["caPort"]))
                        {
                            if (int.TryParse(data["caPort"], out int caPort))
                                app?.SetCAAddress(data["caIP"], caPort);
                        }
                        if (data.ContainsKey("client1IP") && data.ContainsKey("client1Port") && !string.IsNullOrEmpty(data["client1Port"]))
                        {
                            if (int.TryParse(data["client1Port"], out int client1Port))
                                app?.SetClient1Address(data["client1IP"], client1Port);
                        }
                        if (data.ContainsKey("listenPort") && !string.IsNullOrEmpty(data["listenPort"]))
                        {
                            if (int.TryParse(data["listenPort"], out int listenPort))
                                app?.SetListenPort(listenPort);
                        }
                    }
                    SendResponse(response, "{\"status\":\"ok\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "POST" && request.Url?.AbsolutePath == "/sendmessage")
                {
                    using var reader = new System.IO.StreamReader(request.InputStream);
                    var body = await reader.ReadToEndAsync();
                    var data = JsonSerializer.Deserialize<Dictionary<string, string>>(body);
                    if (data != null && data.ContainsKey("message"))
                    {
                        _ = Task.Run(async () => await app!.SendMessage(data["message"]));
                    }
                    SendResponse(response, "{\"status\":\"ok\"}", "application/json; charset=utf-8");
                }

                else if (request.HttpMethod == "GET" && request.Url?.AbsolutePath == "/status")
                {
                    var status = new
                    {
                        hasMyCert = app?.HasMyCert() ?? false,
                        hasClient1Cert = app?.HasClient1Cert() ?? false,
                        hasMasterKey = app?.HasMasterKey() ?? false,
                        hasSessionKey = app?.HasSessionKey() ?? false,
                        isListening = app?.IsListening() ?? false
                    };
                    SendResponse(response, JsonSerializer.Serialize(status), "application/json; charset=utf-8");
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
    <title>Client 2</title>
    <meta charset='utf-8'>
    <style>
        body { font-family: Arial; margin: 20px; }
        .config { margin-bottom: 15px; padding: 10px; background: #f0f0f0; }
        .config div { margin-bottom: 10px; }
        input { width: 120px; }
        input[type='number'] { width: 80px; }
        .status { margin: 5px 0; padding: 8px; background: #eee; }
        button { padding: 10px 15px; margin: 5px; cursor: pointer; }
        button:disabled { opacity: 0.5; }
        #btnSave { background: #28a745; color: white; border: none; }
        #btn2stop { display: none; }
        .message { margin-top: 15px; padding: 10px; background: #e8f5e9; }
        #messageInput { width: 300px; padding: 5px; }
        #logs { background: #000; color: #0f0; padding: 10px; font-family: monospace; height: 400px; overflow-y: auto; white-space: pre-wrap; }
    </style>
</head>
<body>
    <h1>İstemci 2</h1>
    <div class='config'>
        <div><strong>CA Adresi:</strong> IP: <input type='text' id='caIP' value=''> Port: <input type='number' id='caPort' value=''></div>
        <div><strong>Client1 Adresi:</strong> IP: <input type='text' id='client1IP' value=''> Port: <input type='number' id='client1Port' value=''></div>
        <div><strong>Dinleme Portu:</strong> <input type='number' id='listenPort' value=''> <button id='btnSave' onclick='saveAddress()'>Kaydet</button></div>
    </div>
    <div class='status' id='status1'>Durum: Hazır</div>
    <div class='status' id='status2'>Sertifika: Yok</div>
    <div class='status' id='status3'>Anahtarlar: Yok</div>
    <div>
        <button id='btn1' onclick='getCert()'>1. CA'dan Sertifika Al</button>
        <button id='btn2' onclick='startListen()'>2. Dinle</button>
        <button id='btn2stop' onclick='stopListen()'>Dinlemeyi Durdur</button>
        <button id='btn3' onclick='sendCert()' disabled>3. Sertifika Gönder</button>
        <button id='btn4' onclick='masterKey()' disabled>4. Master Key</button>
        <button id='btn5' onclick='sessionKey()' disabled>5. Session Key</button>
    </div>
    <div class='message'>
        <strong>Mesaj Gönder:</strong> <input type='text' id='messageInput' placeholder='Mesajınızı yazın...'> <button id='btnSend' onclick='sendMessage()' disabled>Gönder</button>
    </div>
    <h3>Loglar</h3>
    <div id='logs'></div>
    <script>
        let logInterval;
        function saveAddress() {
            return fetch('/setaddress', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({
                    caIP: document.getElementById('caIP').value,
                    caPort: document.getElementById('caPort').value,
                    client1IP: document.getElementById('client1IP').value,
                    client1Port: document.getElementById('client1Port').value,
                    listenPort: document.getElementById('listenPort').value
                })
            });
        }
        function getCert() { saveAddress().then(() => fetch('/getcert', {method: 'POST'})); }
        function startListen() {
            saveAddress().then(() => {
                fetch('/listen', {method: 'POST'}).then(() => {
                    document.getElementById('btn2').disabled = true;
                    document.getElementById('btn2').textContent = 'Dinleniyor';
                    document.getElementById('btn2stop').style.display = 'inline-block';
                });
            });
        }
        function stopListen() {
            fetch('/stoplisten', {method: 'POST'}).then(() => {
                document.getElementById('btn2').disabled = false;
                document.getElementById('btn2').textContent = '2. Dinle';
                document.getElementById('btn2stop').style.display = 'none';
            });
        }
        function sendCert() { saveAddress().then(() => fetch('/sendcert', {method: 'POST'})); }
        function masterKey() { fetch('/masterkey', {method: 'POST'}); }
        function sessionKey() { fetch('/sessionkey', {method: 'POST'}); }
        function sendMessage() {
            const msg = document.getElementById('messageInput').value;
            if (msg.trim()) {
                fetch('/sendmessage', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({message: msg})
                });
                document.getElementById('messageInput').value = '';
            }
        }
        function updateButtons(status) {
            document.getElementById('btn3').disabled = !status.hasMyCert || !status.isListening;
            document.getElementById('btn4').disabled = !status.hasMyCert || !status.hasClient1Cert;
            document.getElementById('btn5').disabled = !status.hasMasterKey;
            document.getElementById('btnSend').disabled = !status.hasSessionKey;
        }
        logInterval = setInterval(() => {
            fetch('/logs').then(r => r.json()).then(data => {
                    document.getElementById('logs').textContent = data.logs.join('\n');
                    document.getElementById('logs').scrollTop = document.getElementById('logs').scrollHeight;
                    const logs = data.logs.join(' ');
                if (logs.includes('[OK] Sertifika alındı')) document.getElementById('status2').textContent = 'Sertifika: Alındı';
                if (logs.includes('[Master Key]')) document.getElementById('status3').textContent = 'Anahtarlar: Master Key';
                if (logs.includes('[Session Key]')) document.getElementById('status3').textContent = 'Anahtarlar: Session Key';
                });
            fetch('/status').then(r => r.json()).then(data => {
                    updateButtons(data);
                if (data.hasSessionKey) document.getElementById('status3').textContent = 'Anahtarlar: Session Key - Mesaj gönderebilirsiniz';
                });
        }, 500);
        document.getElementById('messageInput').addEventListener('keypress', e => { if (e.key === 'Enter') sendMessage(); });
    </script>
</body>
</html>";
        }
    }
}
