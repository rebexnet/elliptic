using System;

using Ed25519Inner = Chaos.NaCl.Ed25519;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Edwards-curve Digital Signature Algorithm (EdDSA), using an elliptic curve related to X25519.
    /// </summary>
    public class Ed25519
    {
        private const string NAME = "ed25519-sha512";

        /// <summary>
        /// Creates a new instance of <see cref="Ed25519"/> class.
        /// </summary>
        /// <param name="name">Algorithm name. Only <c>"ed25519-sha512"</c> is supported.</param>
        /// <returns>Instance of <see cref="Ed25519"/>, or null.</returns>
        public static object Create(string name)
        {
            if (NAME.Equals(name, StringComparison.OrdinalIgnoreCase))
                return new Ed25519();
            else
                return null;
        }

        private byte[] _privateKey;
        private byte[] _publicKey;

        /// <summary>
        /// Gets algorithm name.
        /// </summary>
        public string Name
        {
            get { return NAME; }
        }

        private void EnsurePrivateKey()
        {
            if (_privateKey != null)
                return;

            if (_publicKey == null)
                GenerateKeyPair();
            else
                throw new InvalidOperationException("Private key not available.");
        }

        private void EnsurePublicKey()
        {
            if (_publicKey != null)
                return;

            GenerateKeyPair();
        }

        private void GenerateKeyPair()
        {
            var seed = new byte[Ed25519Inner.PrivateKeySeedSizeInBytes];
#if NET_2_0 || NETCF_2_0
			var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
			rng.GetBytes(seed);
#else
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
            {
                rng.GetBytes(seed);
            }
#endif
            Ed25519Inner.KeyPairFromSeed(out _publicKey, out _privateKey, seed);
        }

        /// <summary>
        /// Returns public key.
        /// </summary>
        /// <returns>Public key.</returns>
        public byte[] GetPublicKey()
        {
            EnsurePublicKey();
            return (byte[])_publicKey.Clone();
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
        /// Initializes the algorithm from public key.
        /// </summary>
        /// <param name="publicKey">32-byte public key.</param>
        public void FromPublicKey(byte[] publicKey)
        {
            if (publicKey == null)
                throw new ArgumentNullException("publicKey");
            if (publicKey.Length != Ed25519Inner.PublicKeySizeInBytes)
                throw new ArgumentException("Invalid public key.");

            _publicKey = (byte[])publicKey.Clone();
            _privateKey = null;
        }

        /// <summary>
        /// Initializes the algorithm from private key seed.
        /// </summary>
        /// <param name="privateKeySeed">32-byte private key seed.</param>
        public void FromSeed(byte[] privateKeySeed)
        {
            if (privateKeySeed == null)
                throw new ArgumentNullException("privateKeySeed");
            if (privateKeySeed.Length != Ed25519Inner.PrivateKeySeedSizeInBytes)
                throw new ArgumentException("Invalid private key seed.");

            Ed25519Inner.KeyPairFromSeed(out _publicKey, out _privateKey, privateKeySeed);
        }

        /// <summary>
        /// Initializes the algorithm from private key.
        /// </summary>
        /// <param name="privateKey">64-byte expanded private key (32-byte seed followed by 32-byte public key).</param>
        public void FromPrivateKey(byte[] privateKey)
        {
            if (privateKey == null)
                throw new ArgumentNullException("privateKey");
            if (privateKey.Length != Ed25519Inner.ExpandedPrivateKeySizeInBytes)
                throw new ArgumentException("Invalid private key.");

            var seed = new byte[Ed25519Inner.PrivateKeySeedSizeInBytes];
            Array.Copy(privateKey, 0, seed, 0, Ed25519Inner.PrivateKeySeedSizeInBytes);

            byte[] pub, pri;
            Ed25519Inner.KeyPairFromSeed(out pub, out pri, seed);

            for (int i = 0; i < Ed25519Inner.PublicKeySizeInBytes; i++)
            {
                if (pub[i] != privateKey[Ed25519Inner.PublicKeySizeInBytes + i])
                    throw new InvalidOperationException("Mismatched public key.");
            }

            _publicKey = pub;
            _privateKey = pri;
        }

        /// <summary>
        /// Signs the supplied <paramref name="message"/>.
        /// </summary>
        /// <param name="message">Message to sign.</param>
        /// <returns>Signature.</returns>
        public byte[] SignMessage(byte[] message)
        {
            if (message == null)
                throw new ArgumentNullException("message");

            EnsurePrivateKey();
            return Ed25519Inner.Sign(message, _privateKey);
        }

        /// <summary>
        /// Verifies the given signature matches the supplied message.
        /// </summary>
        /// <param name="message">Signed message.</param>
        /// <param name="signature">64-byte signature to verify.</param>
        /// <returns>True if valid; false otherwise.</returns>
        public bool VerifyMessage(byte[] message, byte[] signature)
        {
            if (message == null)
                throw new ArgumentNullException("message");
            if (signature == null)
                throw new ArgumentNullException("signature");

            if (signature.Length != Ed25519Inner.SignatureSizeInBytes)
                return false;

            EnsurePublicKey();
            return Ed25519Inner.Verify(signature, message, _publicKey);
        }
    }
}
