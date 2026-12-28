using System;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Elliptic curve Curve25519 with Diffie Hellman key exchange scheme.
    /// </summary>
    public class Curve25519
    {
        /// <summary>
        /// Elliptic curve Curve25519 with Diffie Hellman key exchange scheme.
        /// </summary>
        public const string Curve25519Sha256 = "curve25519-sha256";

        /// <summary>
        /// Creates a new instance of <see cref="Curve25519"/> class.
        /// </summary>
        /// <param name="algorithmName">Algorithm name. Only <see cref="Curve25519Sha256"/> is supported.</param>
        /// <returns>Instance of <see cref="Curve25519"/>, or null.</returns>
        public static Curve25519 Create(string algorithmName)
        {
            if (Curve25519Sha256.Equals(algorithmName, StringComparison.OrdinalIgnoreCase))
                return new Curve25519();

            return null;
        }

        private byte[] _privateKey;

        /// <summary>
        /// Gets algorithm name.
        /// </summary>
        public string Name
        {
            get { return Curve25519Sha256; }
        }

        private void EnsurePrivateKey()
        {
            if (_privateKey == null)
                _privateKey = Elliptic.Curve25519.CreateRandomPrivateKey();
        }

        /// <summary>
        /// Returns public key.
        /// </summary>
        /// <returns>Public key.</returns>
        public byte[] GetPublicKey()
        {
            EnsurePrivateKey();
            return Elliptic.Curve25519.GetPublicKey(_privateKey);
        }

        /// <summary>
        /// Returns private key.
        /// </summary>
        /// <returns>Private key.</returns>
        public byte[] GetPrivateKey()
        {
            EnsurePrivateKey();
            return (byte[])_privateKey.Clone();
        }

        /// <summary>
        /// Not supported.
        /// </summary>
        public void FromPublicKey(byte[] publicKey)
        {
            throw new NotSupportedException();
        }

        /// <summary>
        /// Initializes the algorithm from private key.
        /// </summary>
        /// <param name="privateKey">32-byte private key.</param>
        public void FromPrivateKey(byte[] privateKey)
        {
            if (privateKey == null)
                throw new ArgumentNullException("privateKey");

            if (privateKey.Length != 32)
                throw new ArgumentException("Private key must be 32 bytes long.", "privateKey");

            _privateKey = (byte[])privateKey.Clone();
        }

        /// <summary>
        /// Returns shared secret for other party's public key and own private key.
        /// </summary>
        /// <param name="otherPublicKey">Other party's 32-byte public key.</param>
        /// <returns>Shared secret key.</returns>
        public byte[] GetSharedSecret(byte[] otherPublicKey)
        {
            if (otherPublicKey == null)
                throw new ArgumentNullException("otherPublicKey");

            EnsurePrivateKey();
            byte[] sharedSecret = Elliptic.Curve25519.GetSharedSecret(_privateKey, otherPublicKey);

            // Check for the all-zero value. This results from the fact that the
            // X25519 function produces zero value if it operates on an input
            // corresponding to a point with small order. See RFC 7748 for details.
            byte check = 0;
            for (int i = 0; i < sharedSecret.Length; i++)
            {
                check |= sharedSecret[i];
            }
            if (check == 0)
            {
                throw new InvalidOperationException("Public key is invalid.");
            }

            return sharedSecret;
        }

    }
}
