using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Common
{
    public class X509Certificate
    {
        [JsonPropertyName("subjectId")]
        public string SubjectId { get; set; } = "";

        [JsonPropertyName("algorithmId")]
        public string AlgorithmId { get; set; } = "";

        [JsonPropertyName("publicKeyValue")]
        public string PublicKeyValue { get; set; } = "";

        [JsonPropertyName("validityPeriod")]
        public ValidityPeriod ValidityPeriod { get; set; }

        [JsonPropertyName("serialNumber")]
        public string SerialNumber { get; set; } = "";

        [JsonPropertyName("caSignature")]
        public string CASignature { get; set; } = "";

        public X509Certificate()
        {
            ValidityPeriod = new ValidityPeriod();
        }

        public string ToJson()
        {
            return JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        }

        public static X509Certificate? FromJson(string json)
        {
            return JsonSerializer.Deserialize<X509Certificate>(json);
        }

        public byte[] GetDataToSign()
        {
            var data = $"{SubjectId}|{AlgorithmId}|{PublicKeyValue}|{ValidityPeriod.NotBefore}|{ValidityPeriod.NotAfter}|{SerialNumber}";
            return Encoding.UTF8.GetBytes(data);
        }

        public override string ToString()
        {
            return $"Subject: {SubjectId}\n" +
                   $"Algorithm: {AlgorithmId}\n" +
                   $"Public Key: {PublicKeyValue.Substring(0, Math.Min(50, PublicKeyValue.Length))}...\n" +
                   $"Valid From: {ValidityPeriod.NotBefore}\n" +
                   $"Valid To: {ValidityPeriod.NotAfter}\n" +
                   $"Serial: {SerialNumber}";
        }
    }

    public class ValidityPeriod
    {
        [JsonPropertyName("notBefore")]
        public DateTime NotBefore { get; set; }

        [JsonPropertyName("notAfter")]
        public DateTime NotAfter { get; set; }

        public ValidityPeriod()
        {
            NotBefore = DateTime.Now;
            NotAfter = DateTime.Now.AddYears(1);
        }
    }
}
