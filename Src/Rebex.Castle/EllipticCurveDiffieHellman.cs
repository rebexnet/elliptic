using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Agreement;
using System;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Elliptic curve Diffie Hellman (ECDH)
    /// </summary>
    public class EllipticCurveDiffieHellman : EllipticCurveAlgorithm
    {
        /// <summary>
        /// Initializes a new instance of EllipticCurveDiffieHellman class.
        /// </summary>
        /// <param name="oid">Object Identifier of the curve.</param>
        /// <param name="curveName">ECC curve name.</param>
        public EllipticCurveDiffieHellman(string oid, string curveName) : base(oid, curveName)
        {
        }

        /// <summary>
        /// Returns shared secret for other party's public key and own private key.
        /// </summary>
        /// <param name="otherPublicKey">Other party's public key.</param>
        /// <returns>Shared secret key.</returns>
        public byte[] GetSharedSecret(byte[] otherPublicKey)
        {
            if (otherPublicKey == null)
                throw new ArgumentNullException("otherPublicKey");

            EnsurePrivate();

            var ecdh2 = CreateBase();
            ecdh2.FromPublicKey(otherPublicKey);

            var agreement = new ECDHBasicAgreement();
            agreement.Init(PrivateKey);

            BigInteger sharedSecret = agreement.CalculateAgreement(ecdh2.PublicKey);
            byte[] sharedSecretBytes = sharedSecret.ToByteArray();

            return sharedSecretBytes;
        }
    }
}
