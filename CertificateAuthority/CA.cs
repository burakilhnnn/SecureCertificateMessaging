using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Common;

namespace CertificateAuthority
{
    public class CA
    {
        private TcpListener? listener;
        private RSAParameters caPrivateKey, caPublicKey;
        private int serialCounter = 1;
        private bool running = false;
        private List<string> logs = new List<string>();
        private int port = 0;

        private void AddLog(string mesaj)
        {
            logs.Add(mesaj);
            if (logs.Count > 100) logs.RemoveAt(0);
            Console.WriteLine(mesaj);
        }

        public List<string> GetLogs() => logs;

        public void SetPort(int portNumber)
        {
            port = portNumber;
        }

        public CA()
        {
            (caPublicKey, caPrivateKey) = CryptographyHelper.GenerateRSAKeyPair();
            AddLog("[Hazir] CA anahtarları oluşturuldu");
        }

        public void Start()
        {
            try
            {
                if (port == 0)
                {
                    AddLog("[HATA] Port numarası ayarlanmamış!");
                    return;
                }
                listener = new TcpListener(IPAddress.Any, port);
                listener.Start();
                running = true;
                AddLog("[OK] CA başlatıldı");
                Task.Run(() => Listen());
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        private void Listen()
        {
            while (running && listener != null)
            {
                try
                {
                    var client = listener.AcceptTcpClient();
                    AddLog($"[Baglanti] {client.Client.RemoteEndPoint}");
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
                    byte[] buf = new byte[4096];
                    var stream = client.GetStream();
                    int len = await stream.ReadAsync(buf, 0, buf.Length);
                    var msg = ProtocolMessage.FromJson(Encoding.UTF8.GetString(buf, 0, len).Trim());
                    
                    if (msg?.Type != MessageType.CertificateRequest) return;

                    var req = JsonSerializer.Deserialize<CertRequest>(msg.Data);
                    if (req == null) return;
                    
                    var cert = new X509Certificate
                    {
                        SubjectId = req.SubjectId,
                        AlgorithmId = "RSA-2048",
                        PublicKeyValue = req.PublicKey,
                        SerialNumber = $"CA-{serialCounter++:D6}",
                        ValidityPeriod = new ValidityPeriod { 
                            NotBefore = DateTime.Now,
                            NotAfter = DateTime.Now.AddYears(1)
                        }
                    };
                    
                    cert.CASignature = CryptographyHelper.SignData(cert.GetDataToSign(), caPrivateKey);

                    var resp = new ProtocolMessage
                    {
                        Type = MessageType.CertificateResponse,
                        Data = JsonSerializer.Serialize(new CertResponse { 
                            Certificate = cert, 
                            CAPublicKey = CryptographyHelper.PublicKeyToString(caPublicKey)
                        })
                    };
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(resp.ToJson()));
                    AddLog($"[Sertifika] Sertifika gönderildi: {req.SubjectId}");
                }
            }
            catch (Exception ex) { AddLog($"[HATA] {ex.Message}"); }
        }

        public void Stop()
        {
            running = false;
            listener?.Stop();
            AddLog("[Durduruldu] CA durduruldu");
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
