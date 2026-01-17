using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Common;

namespace Client1
{

    public class Client1App
    {
        private RSAParameters publicKey, privateKey, caPublicKey;  
        private X509Certificate? myCert, client2Cert;  
        private byte[]? masterKey, sessionKey;  
        private byte[]? n1, n2, sessionN1, sessionN2;  
        private TcpListener? listener;  
        private bool listening = false;  
        private List<string> logs = new List<string>();  
        private string caIP = "";  
        private int caPort = 0;  
        private string client2IP = "";  
        private int client2Port = 0;  
        private int listenPort = 0;  

        private void AddLog(string mesaj)
        {
            logs.Add(mesaj);
            if (logs.Count > 100) logs.RemoveAt(0);
            Console.WriteLine(mesaj);
        }

        public List<string> GetLogs() => logs;
        public bool HasMyCert() => myCert != null;
        public bool HasClient2Cert() => client2Cert != null;
        public bool HasMasterKey() => masterKey != null;
        public bool HasSessionKey() => sessionKey != null;
        public bool IsListening() => listening;
        public void SetCAAddress(string ip, int port) { caIP = ip; caPort = port; }
        public void SetClient2Address(string ip, int port) { client2IP = ip; client2Port = port; }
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

        public Client1App()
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
                        SubjectId = "Client1",  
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
                    AddLog($"[Bağlantı] İstemci2 bağlandı - {client.Client.RemoteEndPoint}");
                    Task.Run(() => HandleClient(client));  
                }
                catch { break; }  
            }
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
                            client2Cert = X509Certificate.FromJson(msg.Data);
                            if (client2Cert == null) break;
                            
                            bool valid = CryptographyHelper.VerifySignature(
                                client2Cert.GetDataToSign(), 
                                client2Cert.CASignature, 
                                caPublicKey
                            );
                            AddLog($"[Sertifika] İstemci2 sertifikası alındı - Doğrulama: {(valid ? "BAŞARILI" : "BAŞARISIZ")} - Seri No: {client2Cert.SerialNumber}");
                            break;
                        }
                        else if (msg.Type == MessageType.EncryptedMessage && sessionKey != null)
                        {
                            byte[] decrypted = CryptographyHelper.DecryptAES(
                                Convert.FromBase64String(msg.Data), 
                                sessionKey
                            );
                            AddLog($"[Mesaj] İstemci2'den mesaj alındı: {Encoding.UTF8.GetString(decrypted)}");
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
                AddLog($"[Gönderiliyor] İstemci2'ye bağlanılıyor... {client2IP}:{client2Port}");
                using var client = new TcpClient();
                await client.ConnectAsync(client2IP, client2Port);

                var msg = new ProtocolMessage { 
                    Type = MessageType.CertificateExchange, 
                    Data = myCert.ToJson() 
                };
                await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes(msg.ToJson()));
                AddLog($"[OK] Sertifika İstemci2'ye gönderildi - Seri No: {myCert.SerialNumber}");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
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

        public async Task DeriveMasterKey()
        {
            if (myCert == null || client2Cert == null) { AddLog("[HATA] Sertifikalar gerekli!"); return; }
            AddLog("[Protokol 2] Master Key türetme başlatılıyor...");
            
            try
            {
                var client2PublicKey = CryptographyHelper.PublicKeyFromString(client2Cert.PublicKeyValue);

                n1 = new byte[32];
                RandomNumberGenerator.Create().GetBytes(n1);
                
                using var client = new TcpClient();
                await client.ConnectAsync(client2IP, client2Port);
                var stream = client.GetStream();

                byte[] idaBytes = Encoding.UTF8.GetBytes("Client1");
                byte[] n1AndIda = new byte[n1.Length + idaBytes.Length];
                Array.Copy(n1, 0, n1AndIda, 0, n1.Length);
                Array.Copy(idaBytes, 0, n1AndIda, n1.Length, idaBytes.Length);

                var msg1 = new ProtocolMessage
                {
                    Type = MessageType.MasterKeyExchange1,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptRSA(n1AndIda, client2PublicKey))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg1.ToJson()));
                AddLog("[Protokol 2-1] E(PUb, [N1 || IDA]) gönderildi");

                string json = await ReadJson(stream);
                if (json == "") { AddLog("[HATA] Bağlantı kapandı"); return; }
                
                var msg2 = ProtocolMessage.FromJson(json);
                if (msg2?.Type != MessageType.MasterKeyExchange2) { AddLog("[HATA] Beklenmeyen mesaj tipi"); return; }

                byte[] decrypted2 = CryptographyHelper.DecryptRSA(Convert.FromBase64String(msg2.Data), privateKey);
                if (decrypted2.Length < n1.Length + 32) { AddLog("[HATA] Geçersiz mesaj formatı"); return; }

                byte[] receivedN1 = new byte[n1.Length];
                Array.Copy(decrypted2, 0, receivedN1, 0, n1.Length);
                n2 = new byte[32];
                Array.Copy(decrypted2, n1.Length, n2, 0, 32);

                if (!n1.SequenceEqual(receivedN1)) { AddLog("[HATA] N1 doğrulama başarısız!"); return; }
                AddLog("[Protokol 2-2] E(PUa, [N1 || N2]) alındı ve doğrulandı");

                var msg3 = new ProtocolMessage
                {
                    Type = MessageType.MasterKeyExchange3,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptRSA(n2, client2PublicKey))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg3.ToJson()));
                AddLog("[Protokol 2-3] E(PUb, N2) gönderildi");

                masterKey = CryptographyHelper.DeriveMasterKey(
                    CryptographyHelper.PublicKeyFromString(myCert.PublicKeyValue), 
                    client2PublicKey, 
                    "Client1", 
                    "Client2"
                );

                using (var sha256 = SHA256.Create())
                {
                    byte[] combined = new byte[masterKey.Length + n1.Length + n2.Length];
                    Array.Copy(masterKey, 0, combined, 0, masterKey.Length);
                    Array.Copy(n1, 0, combined, masterKey.Length, n1.Length);
                    Array.Copy(n2, 0, combined, masterKey.Length + n1.Length, n2.Length);
                    masterKey = sha256.ComputeHash(combined);
                }

                byte[] masterKeyHash;
                using (var sha256 = SHA256.Create())
                    masterKeyHash = sha256.ComputeHash(masterKey);
                
                var msg4 = new ProtocolMessage
                {
                    Type = MessageType.MasterKeyExchange4,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptRSA(masterKeyHash, client2PublicKey))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg4.ToJson()));
                AddLog("[Protokol 2-4] E(PUb, E(PRa, Ks)) gönderildi");
                AddLog($"[Master Key] Oluşturuldu - Uzunluk: {masterKey.Length} byte");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        public async Task DeriveSessionKey()
        {
            if (masterKey == null) { AddLog("[HATA] Önce Master Key!"); return; }
            AddLog("[Protokol 3] Session Key türetme başlatılıyor...");
            
            try
            {
                
                sessionN1 = new byte[32];
                RandomNumberGenerator.Create().GetBytes(sessionN1);
                
                using var client = new TcpClient();
                await client.ConnectAsync(client2IP, client2Port);
                var stream = client.GetStream();

                var msg1 = new ProtocolMessage
                {
                    Type = MessageType.SessionKeyExchange1,
                    Data = $"Client1||{Convert.ToBase64String(sessionN1)}"
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg1.ToJson()));
                AddLog("[Protokol 3-1] IDA || N1 gönderildi (şifresiz)");

                string json = await ReadJson(stream);
                if (json == "") { AddLog("[HATA] Bağlantı kapandı"); return; }
                
                var msg2 = ProtocolMessage.FromJson(json);
                if (msg2?.Type != MessageType.SessionKeyExchange2) { AddLog("[HATA] Beklenmeyen mesaj tipi"); return; }

                byte[] decrypted2 = CryptographyHelper.DecryptAES(Convert.FromBase64String(msg2.Data), masterKey);
                string[] parts = Encoding.UTF8.GetString(decrypted2).Split(new[] { "||" }, StringSplitOptions.None);
                
                if (parts.Length != 5) { AddLog("[HATA] Geçersiz mesaj formatı"); return; }

                byte[] receivedKs = Convert.FromBase64String(parts[0]);  
                sessionN2 = Convert.FromBase64String(parts[4]);  

                if (parts[1] != "Client1" || parts[2] != "Client2") { AddLog("[HATA] ID doğrulama başarısız!"); return; }

                using (var sha256 = SHA256.Create())
                {
                    byte[] expectedF_N1 = sha256.ComputeHash(sessionN1);
                    if (!expectedF_N1.SequenceEqual(Convert.FromBase64String(parts[3]))) 
                    { 
                        AddLog("[HATA] f(N1) doğrulama başarısız!"); 
                        return; 
                    }
                }
                
                sessionKey = receivedKs;
                AddLog("[Protokol 3-2] E(Km, [Ks || IDA || IDB || f(N1) || N2]) alındı ve doğrulandı");

                byte[] f_N2;
                using (var sha256 = SHA256.Create())
                    f_N2 = sha256.ComputeHash(sessionN2);
                
                var msg3 = new ProtocolMessage
                {
                    Type = MessageType.SessionKeyExchange3,
                    Data = Convert.ToBase64String(CryptographyHelper.EncryptAES(f_N2, sessionKey))
                };
                await stream.WriteAsync(Encoding.UTF8.GetBytes(msg3.ToJson()));
                AddLog("[Protokol 3-3] E(Ks, f(N2)) gönderildi");
                AddLog($"[Session Key] Oluşturuldu - Uzunluk: {sessionKey.Length} byte");
                AddLog("[Başarılı] Anahtar değişimi tamamlandı!");
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        public async Task SendMessage(string mesaj)
        {
            if (sessionKey == null) { AddLog("[HATA] Önce Session Key!"); return; }
            try
            {
                AddLog($"[Gönderiliyor] Mesaj şifreleniyor ve gönderiliyor...");
                using var client = new TcpClient();
                await client.ConnectAsync(client2IP, client2Port);
                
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
