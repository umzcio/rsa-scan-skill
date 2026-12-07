using System.Security.Cryptography;
var rsa = RSA.Create(3072);
var old = new RSACryptoServiceProvider(2048);
var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var dh = ECDiffieHellman.Create();
