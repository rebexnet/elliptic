## Introduction

Elliptic Curve Cryptography (ECC) used to be viewed an attractive alternative to classic public-key algorithms based on modular exponentiation. Compared to the algortihms such as RSA, DSA or Diffie-Hellman, elliptic curve cryptography promised to offer equivalent security with smaller key sizes.

Before the arrival of Windows 10 and .NET Core, built-in support for ECC algorithms in Microsoft Windows and .NET Framework used to be limited. Until Windows 8.1, the OS only supported Elliptic Curve DSA (ECDSA) and Elliptic Curve Diffie Hellman (ECDH) based on NIST P-256, P-384 and P-521 curves. Additionally, MS CNG API implementation of ECDH was not suitable for SSH key exchange due to lack of support for compatible shared secret padding mode. 

To work around these limitations, we published this set of assemblies that provide a simple-to-use API on top of thrid-party ECC libraries. See [Rebex KB](https://www.rebex.net/kb/simple-elliptic-curve-libraries/) for details and list of supported platforms.

## Credentials

These assemblies are based on:
- [The Bouncy Castle Cryptography Library](https://github.com/bcgit/bc-csharp) by the Legion of the Bouncy Castle Inc.
- [Curve25519 library](https://github.com/hanswolff/curve25519) by Hans Wolff, based on previous work by Dmitry Skiba [sahn0] and Matthijs van Duin.
- [Ed25519 library](https://github.com/CodesInChaos/Chaos.NaCl) by Christian Winnerlein (CodesInChaos), based on the SUPERCOP "ref10" implementation.

## Disclaimer

Recently, the security of ECC algorithms has been brought into question in light of NSA's [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) advisory, which urges organizations to abandon ECC with 256-bit keys, and push towards [post-quantum cryptography (PQC)](https://github.com/rebexnet/rebexpqc).

Some or all of these algorithms might be susceptible to [timing attacks](https://research.kudelskisecurity.com/2017/01/16/when-constant-time-source-may-not-save-you/). ECDH key exchange in context of SSH and TLS is immune (a private key is only used once and then discarded), but we cannot wouch for ECDSA and Ed25519 implementations.

## Installation

The packages can be installed using [NuGet](https://www.nuget.org/profiles/rebex) package manager:
```powershell
PM> Install-Package Rebex.Elliptic.Castle
PM> Install-Package Rebex.Elliptic.Curve25519
PM> Install-Package Rebex.Elliptic.Ed25519
```

## Usage within Rebex libraries

To use these assemblies as [plugins for Rebex libraries](https://www.rebex.net/kb/simple-elliptic-curve-libraries/), add the following code to register them:

```csharp
// import NISTP and Brainpool curves
AsymmetricKeyAlgorithm.Register(EllipticCurveAlgorithm.Create);

// import Curve25519
AsymmetricKeyAlgorithm.Register(Curve25519.Create);

// import Ed25519
AsymmetricKeyAlgorithm.Register(Ed25519.Create);
```

