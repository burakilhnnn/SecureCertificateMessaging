using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Common
{
    public enum MessageType
    {
        CertificateRequest,
        CertificateResponse,
        CertificateExchange,
        MasterKeyExchange1,
        MasterKeyExchange2,
        MasterKeyExchange3,
        MasterKeyExchange4,
        SessionKeyExchange1,
        SessionKeyExchange2,
        SessionKeyExchange3,
        EncryptedMessage,
        Error
    }

    public class ProtocolMessage
    {
        [JsonPropertyName("type")]
        public MessageType Type { get; set; }

        [JsonPropertyName("data")]
        public string Data { get; set; } = "";

        [JsonPropertyName("timestamp")]
        public DateTime Timestamp { get; set; }

        public ProtocolMessage()
        {
            Timestamp = DateTime.Now;
        }

        public string ToJson()
        {
            return JsonSerializer.Serialize(this);
        }

        public static ProtocolMessage? FromJson(string json)
        {
            return JsonSerializer.Deserialize<ProtocolMessage>(json);
        }
    }
}
