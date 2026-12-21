using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Security.Cryptography;

namespace Org.BouncyCastle.Crypto
{
    public interface IAsymmetricCipherKeyPairGenerator
    {
    }
}

namespace Org.BouncyCastle.Crypto.EC
{
    public static class ECUtilities
    {
        /// <summary>Look up the <see cref="X9ECParameters"/> for the curve with the given name.</summary>
        /// <param name="name">The name of the curve.</param>
        public static X9ECParameters FindECCurveByName(string name)
        {
            X9ECParameters ecP = SecNamedCurves.GetByName(name);
            if (ecP == null)
            {
                ecP = NistNamedCurves.GetByName(name);
            }
            if (ecP == null)
            {
                ecP = TeleTrusTNamedCurves.GetByName(name);
            }
            return ecP;
        }

        /// <summary>Look up the <see cref="X9ECParameters"/> for the curve with the given
        /// <see cref="DerObjectIdentifier">OID</see>.</summary>
        /// <param name="oid">The <see cref="DerObjectIdentifier">OID</see> for the curve.</param>
        public static X9ECParameters FindECCurveByOid(DerObjectIdentifier oid)
        {
            X9ECParameters ecP = SecNamedCurves.GetByOid(oid);

            // NOTE: All the NIST curves are currently from SEC, so no point in redundant OID lookup

            if (ecP == null)
            {
                ecP = TeleTrusTNamedCurves.GetByOid(oid);
            }
            return ecP;
        }

        /// <summary>Look up the name of the curve with the given <see cref="DerObjectIdentifier">OID</see>.</summary>
        /// <param name="oid">The <see cref="DerObjectIdentifier">OID</see> for the curve.</param>
        public static string GetName(DerObjectIdentifier oid)
        {
            string name = SecNamedCurves.GetName(oid);
            if (name == null)
            {
                name = NistNamedCurves.GetName(oid);
            }
            if (name == null)
            {
                name = TeleTrusTNamedCurves.GetName(oid);
            }
            return name;
        }

        /// <summary>Look up the <see cref="DerObjectIdentifier">OID</see> of the curve with the given name.</summary>
        /// <param name="name">The name of the curve.</param>
        public static DerObjectIdentifier FindECCurveOid(string name)
        {
            DerObjectIdentifier oid = SecNamedCurves.GetOid(name);
            if (oid == null)
            {
                oid = NistNamedCurves.GetOid(name);
            }
            if (oid == null)
            {
                oid = TeleTrusTNamedCurves.GetOid(name);
            }
            return oid;
        }
    }
}

namespace Org.BouncyCastle.Security
{
    public static class ParameterUtilities
    {
        internal static ICipherParameters GetRandom(ICipherParameters parameters, out SecureRandom random)
        {
            var p = parameters as ParametersWithRandom;
            if (p == null)
            {
                random = null;
                return parameters;
            }

            random = p.Random;
            return p.Parameters;
        }

        internal static ICipherParameters IgnoreRandom(ICipherParameters parameters)
        {
            var p = parameters as ParametersWithRandom;
            if (p == null)
            {
                return parameters;
            }

            return p.Parameters;
        }
    }

    public class SecureRandom : Random
    {
        private static readonly SecureRandom Instance = new();

        public static SecureRandom ArbitraryRandom => Instance;

#if !NETSTANDARD2_1_OR_GREATER
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public override void NextBytes(Span<byte> buffer)
        {
#if NETSTANDARD2_1_OR_GREATER
            RandomNumberGenerator.Fill(buffer);
#else
            _rng.GetBytes(buffer);
#endif
        }
#endif

        public override void NextBytes(byte[] buffer)
        {
#if NETSTANDARD2_1_OR_GREATER
            RandomNumberGenerator.Fill(buffer);
#else
            _rng.GetBytes(buffer);
#endif
        }
    }
}

namespace Org.BouncyCastle.Crypto.Signers
{
    public static class SignerUtilities
    {
        public static ISigner GetSigner(string algorithm)
        {
            IDigest digest;
            switch (algorithm)
            {
                case "SHA-256withECDSA":
                    digest = new Sha256Digest();
                    break;
                case "SHA-384withECDSA":
                    digest = new Sha384Digest();
                    break;
                case "SHA-512withECDSA":
                    digest = new Sha512Digest();
                    break;
                default:
                    throw new InvalidOperationException("Unsupported signing algorithm.");
            }

            return new DsaDigestSigner(new ECDsaSigner(), digest);
        }
    }
}
