using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Common;

namespace Client2
{

    public class Client2App
    {
        private RSAParameters publicKey, privateKey, caPublicKey;
        private X509Certificate? myCert, client1Cert;
        private byte[]? masterKey, sessionKey;
        private byte[]? n1, n2, sessionN1, sessionN2;
        private TcpListener? listener;
        private bool listening = false;
        private List<string> logs = new List<string>();
        private string caIP = "";
        private int caPort = 0;
        private string client1IP = "";
        private int client1Port = 0;
        private int listenPort = 0;

        private void AddLog(string mesaj)
        {
            logs.Add(mesaj);
            if (logs.Count > 100) logs.RemoveAt(0);
            Console.WriteLine(mesaj);
        }

        public List<string> GetLogs() => logs;
        public bool HasMyCert() => myCert != null;
        public bool HasClient1Cert() => client1Cert != null;
        public bool HasMasterKey() => masterKey != null;
        public bool HasSessionKey() => sessionKey != null;
        public bool IsListening() => listening;
        public void SetCAAddress(string ip, int port) { caIP = ip; caPort = port; }
        public void SetClient1Address(string ip, int port) { client1IP = ip; client1Port = port; }
        public void SetListenPort(int port) 
        { 
            if (listening && port != listenPort) StopListen();
            listenPort = port; 
        }
        
        public void StopListen()
        {
            if (!listening) return;
            listening = false;
            listener?.Stop();
            listener = null;
        }

        public Client2App()
        {
            (publicKey, privateKey) = CryptographyHelper.GenerateRSAKeyPair();
        }

        public async Task GetCert()
        {
            try
            {
                AddLog($"[Bağlanıyor] CA'ya bağlanılıyor... {caIP}:{caPort}");
                using var client = new TcpClient();
                await client.ConnectAsync(caIP, caPort);
                var stream = client.GetStream();

                var req = new ProtocolMessage
                {
                    Type = MessageType.CertificateRequest,
                    Data = JsonSerializer.Serialize(new CertRequest { 
                        SubjectId = "Client2",
                        PublicKey = CryptographyHelper.PublicKeyToString(publicKey)
                    })
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(req.ToJson()));
                AddLog("[Gönderildi] Sertifika isteği CA'ya gönderildi");

                byte[] buf = new byte[8192];
                int len = await stream.ReadAsync(buf, 0, buf.Length);
                var resp = ProtocolMessage.FromJson(Encoding.UTF8.GetString(buf, 0, len).Trim());
                var certResp = JsonSerializer.Deserialize<CertResponse>(resp?.Data ?? "");

                if (certResp?.Certificate == null) return;
                myCert = certResp.Certificate;
                caPublicKey = CryptographyHelper.PublicKeyFromString(certResp.CAPublicKey);
                AddLog($"[OK] Sertifika alındı! Seri No: {myCert.SerialNumber}");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        public void StartListen()
        {
            try
            {
                if (listening) StopListen();
                listener = new TcpListener(IPAddress.Any, listenPort);
                listener.Start();
                listening = true;
                AddLog($"[OK] Dinleme başlatıldı - Port: {listenPort}");
                Task.Run(() => Listen());
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        private void Listen()
        {
            while (listening && listener != null)
            {
                try
                {
                    var client = listener.AcceptTcpClient();
                    AddLog($"[Bağlantı] İstemci1 bağlandı - {client.Client.RemoteEndPoint}");
                    Task.Run(() => HandleClient(client));
                }
                catch { break; }
            }
        }

        private async Task<string> ReadJson(NetworkStream stream)
        {
            var jsonBuilder = new StringBuilder();
            byte[] buffer = new byte[1024];
            int bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length);
            if (bytesRead == 0) return "";
            jsonBuilder.Append(Encoding.UTF8.GetString(buffer, 0, bytesRead));

            string jsonSoFar = jsonBuilder.ToString();
            int braceCount = 0;
            int startPos = jsonSoFar.IndexOf('{');
            if (startPos >= 0)
            {
                for (int i = startPos; i < jsonSoFar.Length; i++)
                {
                    if (jsonSoFar[i] == '{') braceCount++;
                    if (jsonSoFar[i] == '}') braceCount--;
                    if (braceCount == 0 && i > startPos)
                    {

                        return jsonSoFar.Substring(startPos, i - startPos + 1);
                    }
                }
            }

            while (braceCount > 0)
            {
                bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length);
                if (bytesRead == 0) break;
                string newData = Encoding.UTF8.GetString(buffer, 0, bytesRead);
                jsonBuilder.Append(newData);
                jsonSoFar = jsonBuilder.ToString();
                
                for (int i = startPos; i < jsonSoFar.Length; i++)
                {
                    if (jsonSoFar[i] == '{') braceCount++;
                    if (jsonSoFar[i] == '}') braceCount--;
                    if (braceCount == 0 && i > startPos)
                    {
                        return jsonSoFar.Substring(startPos, i - startPos + 1);
                    }
                }
            }
            return jsonBuilder.ToString().Trim();
        }

        private async void HandleClient(TcpClient client)
        {
            try
            {
                using (client)
                {
                    var stream = client.GetStream();
                    
                    while (client.Connected)
                    {
                        string json = await ReadJson(stream);
                        if (json == "") break;
                        
                        var msg = ProtocolMessage.FromJson(json);
                        if (msg == null) break;

                        if (msg.Type == MessageType.CertificateExchange)
                        {
                            client1Cert = X509Certificate.FromJson(msg.Data);
                            if (client1Cert == null) break;
                            
                            bool valid = CryptographyHelper.VerifySignature(
                                client1Cert.GetDataToSign(), 
                                client1Cert.CASignature, 
                                caPublicKey
                            );
                            AddLog($"[Sertifika] İstemci1 sertifikası alındı - Doğrulama: {(valid ? "BAŞARILI" : "BAŞARISIZ")} - Seri No: {client1Cert.SerialNumber}");
                            break;
                        }
                        else if (msg.Type == MessageType.MasterKeyExchange1)
                        {
                            await HandleMasterKeyExchange1(stream, msg.Data);
                        }
                        else if (msg.Type == MessageType.MasterKeyExchange3)
                        {
                            await HandleMasterKeyExchange3(stream, msg.Data);
                        }
                        else if (msg.Type == MessageType.MasterKeyExchange4)
                        {
                            await HandleMasterKeyExchange4(stream, msg.Data);
                            break;
                        }
                        else if (msg.Type == MessageType.SessionKeyExchange1 && masterKey != null)
                        {
                            await HandleSessionKeyExchange1(stream, msg.Data);
                        }
                        else if (msg.Type == MessageType.SessionKeyExchange3 && sessionKey != null)
                        {
                            await HandleSessionKeyExchange3(msg.Data);
                            break;
                        }
                        else if (msg.Type == MessageType.EncryptedMessage && sessionKey != null)
                        {
                            byte[] decrypted = CryptographyHelper.DecryptAES(
                                Convert.FromBase64String(msg.Data), 
                                sessionKey
                            );
                            AddLog($"[Mesaj] İstemci1'den mesaj alındı: {Encoding.UTF8.GetString(decrypted)}");
                            break;
                        }
                        else
                        {
                            break;
                        }
                    }
                }
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        public async Task SendCert()
        {
            if (myCert == null) { AddLog("[HATA] Önce sertifika al!"); return; }
            try
            {
                AddLog($"[Gönderiliyor] İstemci1'e bağlanılıyor... {client1IP}:{client1Port}");
                using var client = new TcpClient();
                await client.ConnectAsync(client1IP, client1Port);

                var msg = new ProtocolMessage { 
                    Type = MessageType.CertificateExchange, 
                    Data = myCert.ToJson() 
                };
                await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes(msg.ToJson()));
                AddLog($"[OK] Sertifika İstemci1'e gönderildi - Seri No: {myCert.SerialNumber}");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        private async Task HandleMasterKeyExchange1(NetworkStream stream, string data)
        {
            try
            {
                byte[] encrypted1 = Convert.FromBase64String(data);
                byte[] decrypted1 = CryptographyHelper.DecryptRSA(encrypted1, privateKey);
                
                if (decrypted1.Length < 32) { AddLog("[HATA] Geçersiz mesaj formatı"); return; }
                
                n1 = new byte[32];
                Array.Copy(decrypted1, 0, n1, 0, 32);
                string receivedIda = Encoding.UTF8.GetString(decrypted1, 32, decrypted1.Length - 32);
                
                if (receivedIda != "Client1")
                {
                    AddLog("[HATA] IDA doğrulama başarısız!");
                    return;
                }
                AddLog("[Protokol 2-1] E(PUb, [N1 || IDA]) alındı ve doğrulandı");
                
                var client1PublicKey = CryptographyHelper.PublicKeyFromString(client1Cert!.PublicKeyValue);
                
                n2 = new byte[32];
                RandomNumberGenerator.Create().GetBytes(n2);
                
                byte[] n1AndN2 = new byte[n1.Length + n2.Length];
                Array.Copy(n1, 0, n1AndN2, 0, n1.Length);
                Array.Copy(n2, 0, n1AndN2, n1.Length, n2.Length);
                
                var msg2 = new ProtocolMessage
                {
                    Type = MessageType.MasterKeyExchange2,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptRSA(n1AndN2, client1PublicKey))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg2.ToJson()));
                AddLog("[Protokol 2-2] E(PUa, [N1 || N2]) gönderildi");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        private Task HandleMasterKeyExchange3(NetworkStream stream, string data)
        {
            try
            {
                byte[] encrypted3 = Convert.FromBase64String(data);
                byte[] decrypted3 = CryptographyHelper.DecryptRSA(encrypted3, privateKey);
                
                if (!n2!.SequenceEqual(decrypted3))
                {
                    AddLog("[HATA] N2 doğrulama başarısız!");
                    return Task.CompletedTask;
                }
                AddLog("[Protokol 2-3] E(PUb, N2) alındı ve doğrulandı");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
            return Task.CompletedTask;
        }

        private Task HandleMasterKeyExchange4(NetworkStream stream, string data)
        {
            try
            {
                byte[] outerEncrypted = Convert.FromBase64String(data);
                byte[] receivedMasterKeyHash = CryptographyHelper.DecryptRSA(outerEncrypted, privateKey);
                
                var client1PublicKey = CryptographyHelper.PublicKeyFromString(client1Cert!.PublicKeyValue);
                masterKey = CryptographyHelper.DeriveMasterKey(
                    client1PublicKey, 
                    CryptographyHelper.PublicKeyFromString(myCert!.PublicKeyValue), 
                    "Client1", 
                    "Client2"
                );
                
                using (var sha256 = SHA256.Create())
                {
                    byte[] combined = new byte[masterKey.Length + n1!.Length + n2!.Length];
                    Array.Copy(masterKey, 0, combined, 0, masterKey.Length);
                    Array.Copy(n1, 0, combined, masterKey.Length, n1.Length);
                    Array.Copy(n2, 0, combined, masterKey.Length + n1.Length, n2.Length);
                    masterKey = sha256.ComputeHash(combined);
                }
                
                byte[] computedMasterKeyHash;
                using (var sha256 = SHA256.Create())
                    computedMasterKeyHash = sha256.ComputeHash(masterKey);
                
                if (!computedMasterKeyHash.SequenceEqual(receivedMasterKeyHash))
                {
                    AddLog("[HATA] Master key hash doğrulama başarısız!");
                    return Task.CompletedTask;
                }
                
                AddLog("[Protokol 2-4] E(PUb, E(PRa, Ks)) alındı ve doğrulandı");
                AddLog($"[Master Key] Oluşturuldu - Uzunluk: {masterKey.Length} byte");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
            return Task.CompletedTask;
        }

        private async Task HandleSessionKeyExchange1(NetworkStream stream, string data)
        {
            try
            {
                string[] parts = data.Split(new[] { "||" }, StringSplitOptions.None);
                if (parts.Length != 2) { AddLog("[HATA] Geçersiz mesaj formatı"); return; }
                
                string receivedIda = parts[0];
                sessionN1 = Convert.FromBase64String(parts[1]);
                
                if (receivedIda != "Client1")
                {
                    AddLog("[HATA] IDA doğrulama başarısız!");
                    return;
                }
                AddLog("[Protokol 3-1] IDA || N1 alındı (şifresiz)");
                
                sessionN2 = new byte[32];
                RandomNumberGenerator.Create().GetBytes(sessionN2);
                
                sessionKey = new byte[32];
                RandomNumberGenerator.Create().GetBytes(sessionKey);
                
                byte[] f_N1;
                using (var sha256 = SHA256.Create())
                    f_N1 = sha256.ComputeHash(sessionN1);
                
                string message2 = $"{Convert.ToBase64String(sessionKey)}||Client1||Client2||{Convert.ToBase64String(f_N1)}||{Convert.ToBase64String(sessionN2)}";
                
                var msg2 = new ProtocolMessage
                {
                    Type = MessageType.SessionKeyExchange2,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptAES(Encoding.UTF8.GetBytes(message2), masterKey!))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg2.ToJson()));
                AddLog("[Protokol 3-2] E(Km, [Ks || IDA || IDB || f(N1) || N2]) gönderildi");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        private Task HandleSessionKeyExchange3(string data)
        {
            try
            {
                byte[] encrypted3 = Convert.FromBase64String(data);
                if (sessionKey == null || sessionN2 == null)
                {
                    AddLog("[HATA] Session key veya N2 eksik!");
                    return Task.CompletedTask;
                }
                byte[] decrypted3 = CryptographyHelper.DecryptAES(encrypted3, sessionKey);
                
                byte[] expectedF_N2;
                using (var sha256 = SHA256.Create())
                    expectedF_N2 = sha256.ComputeHash(sessionN2);
                
                if (!expectedF_N2.SequenceEqual(decrypted3))
                {
                    AddLog("[HATA] f(N2) doğrulama başarısız!");
                    return Task.CompletedTask;
                }
                
                AddLog("[Protokol 3-3] E(Ks, f(N2)) alındı ve doğrulandı");
                AddLog($"[Session Key] Oluşturuldu - Uzunluk: {sessionKey.Length} byte");
                AddLog("[Başarılı] Anahtar değişimi tamamlandı!");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
            return Task.CompletedTask;
        }

        public async Task SendMessage(string mesaj)
        {
            if (sessionKey == null) { AddLog("[HATA] Önce Session Key!"); return; }
            try
            {
                AddLog($"[Gönderiliyor] Mesaj şifreleniyor ve gönderiliyor...");
                using var client = new TcpClient();
                await client.ConnectAsync(client1IP, client1Port);
                
                var msg = new ProtocolMessage { 
                    Type = MessageType.EncryptedMessage, 
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptAES(Encoding.UTF8.GetBytes(mesaj), sessionKey)) 
                };
                await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes(msg.ToJson()));
                AddLog($"[OK] Şifreli mesaj gönderildi: {mesaj}");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }
    }

    class CertRequest { 
        public string SubjectId { get; set; } = "";
        public string PublicKey { get; set; } = "";
    }
    
    class CertResponse { 
        public X509Certificate Certificate { get; set; } = new();
        public string CAPublicKey { get; set; } = "";
    }
}
