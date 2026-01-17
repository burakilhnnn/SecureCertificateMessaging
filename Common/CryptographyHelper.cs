using System;
using System.Security.Cryptography;
using System.Text;

namespace Common
{
    public static class CryptographyHelper
    {
        public static string SignData(byte[] veri, RSAParameters gizliAnahtar)
        {
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(gizliAnahtar);
                byte[] imza = rsa.SignData(veri, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return Convert.ToBase64String(imza);
            }
        }

        public static bool VerifySignature(byte[] veri, string imza, RSAParameters acikAnahtar)
        {
            try
            {
                using (var rsa = RSA.Create())
                {
                    rsa.ImportParameters(acikAnahtar);
                    byte[] imzaBaytlari = Convert.FromBase64String(imza);
                    return rsa.VerifyData(veri, imzaBaytlari, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
            }
            catch
            {
                return false;
            }
        }

        public static (RSAParameters PublicKey, RSAParameters PrivateKey) GenerateRSAKeyPair(int anahtarBoyutu = 2048)
        {
            using (var rsa = RSA.Create(anahtarBoyutu))
            {
                return (rsa.ExportParameters(false), rsa.ExportParameters(true));
            }
        }

        public static string PublicKeyToString(RSAParameters acikAnahtar)
        {
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(acikAnahtar);
                return Convert.ToBase64String(rsa.ExportRSAPublicKey());
            }
        }

        public static RSAParameters PublicKeyFromString(string acikAnahtarString)
        {
            using (var rsa = RSA.Create())
            {
                rsa.ImportRSAPublicKey(Convert.FromBase64String(acikAnahtarString), out _);
                return rsa.ExportParameters(false);
            }
        }

        public static byte[] EncryptRSA(byte[] veri, RSAParameters acikAnahtar)
        {
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(acikAnahtar);
                return rsa.Encrypt(veri, RSAEncryptionPadding.OaepSHA256);
            }
        }

        public static byte[] DecryptRSA(byte[] sifreliVeri, RSAParameters gizliAnahtar)
        {
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(gizliAnahtar);
                return rsa.Decrypt(sifreliVeri, RSAEncryptionPadding.OaepSHA256);
            }
        }

        public static byte[] DeriveMasterKey(RSAParameters istemci1AcikAnahtari, RSAParameters istemci2AcikAnahtari, string istemci1Kimligi, string istemci2Kimligi)
        {
            string birlesik = $"{PublicKeyToString(istemci1AcikAnahtari)}{PublicKeyToString(istemci2AcikAnahtari)}{istemci1Kimligi}{istemci2Kimligi}";
            
            using (var sha256 = SHA256.Create())
            {
                return sha256.ComputeHash(Encoding.UTF8.GetBytes(birlesik));
            }
        }

        public static byte[] EncryptAES(byte[] veri, byte[] anahtar)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = anahtar;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.GenerateIV();

                using (var encryptor = aes.CreateEncryptor())
                {
                    byte[] sifreliVeri = encryptor.TransformFinalBlock(veri, 0, veri.Length);
                    
                    byte[] sonuc = new byte[aes.IV.Length + sifreliVeri.Length];
                    Array.Copy(aes.IV, 0, sonuc, 0, aes.IV.Length);
                    Array.Copy(sifreliVeri, 0, sonuc, aes.IV.Length, sifreliVeri.Length);
                    return sonuc;
                }
            }
        }

        public static byte[] DecryptAES(byte[] sifreliVeri, byte[] anahtar)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = anahtar;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                byte[] iv = new byte[aes.BlockSize / 8];
                byte[] sifreliMetin = new byte[sifreliVeri.Length - iv.Length];
                Array.Copy(sifreliVeri, 0, iv, 0, iv.Length);
                Array.Copy(sifreliVeri, iv.Length, sifreliMetin, 0, sifreliMetin.Length);

                aes.IV = iv;

                using (var decryptor = aes.CreateDecryptor())
                {
                    return decryptor.TransformFinalBlock(sifreliMetin, 0, sifreliMetin.Length);
                }
            }
        }
    }
}
