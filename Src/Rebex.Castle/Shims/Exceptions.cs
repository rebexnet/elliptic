using System;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    public class Asn1Exception : IOException
    {
        public Asn1Exception(string message) : base(message)
        {
        }

        public Asn1Exception(string message, Exception innerException) : base(message, innerException)
        {
        }
    }

    public class Asn1ParsingException : InvalidOperationException
    {
        public Asn1ParsingException(string message) : base(message)
        {
        }

        public Asn1ParsingException(string message, Exception innerException) : base(message, innerException)
        {
        }
    }
}

namespace Org.BouncyCastle.Security
{
    public class KeyException : Exception
    {
        public KeyException(string message) : base(message)
        {
        }
    }

    public class InvalidKeyException : KeyException
    {
        public InvalidKeyException(string message) : base(message)
        {
        }
    }

    public class InvalidParameterException : KeyException
    {
        public InvalidParameterException(string message) : base(message)
        {
        }
    }
}
