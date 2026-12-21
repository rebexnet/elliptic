using System;
using System.Collections.Generic;
using System.Text;

namespace Org.BouncyCastle.Utilities
{
    public interface IMemoable
    {
    }

    public static class Properties
    {
        public const string Asn1AllowUnsafeInteger = null;
        public const string Asn1MaxDepth = null;
        public const string Asn1MaxLimit = null;
        public const string DHMaxSize = null;
        public const string DsaMaxSize = null;
        public const string ECF2mMaxSize = null;
        public const string ECFpMaxSize = null;
        public const string ECFpCertainty = null;

        public static bool TryGetInt32(string propertyName, out int propertyValue)
        {
            propertyValue = default;
            return false;
        }

        internal static bool GetBoolean(string propertyName, bool defaultValue) => defaultValue;

        internal static int GetInt32(string propertyName, int defaultValue) => defaultValue;
    }
}

namespace Org.BouncyCastle.Utilities.Date
{
    public static class DateTimeUtilities
    {
        public static DateTime WithPrecisionSecond(DateTime dateTime) =>
            dateTime.AddTicks(-(dateTime.Ticks % TimeSpan.TicksPerSecond));
    }
}

namespace Org.BouncyCastle.Utilities.Collections
{
    public static class CollectionUtilities
    {
        public static V GetValueOrNull<K, V>(IDictionary<K, V> d, K k)
            where V : class
        {
            return d.TryGetValue(k, out var v) ? v : null;
        }

        public static TResult[] Map<T, TResult>(T[] ts, Func<T, TResult> f)
        {
            int count = ts.Length;
            var result = new TResult[count];
            for (int i = 0; i < count; ++i)
            {
                result[i] = f(ts[i]);
            }
            return result;
        }

        public static TResult[] Map<T, TResult>(IReadOnlyCollection<T> c, Func<T, TResult> f)
        {
            int count = c.Count, pos = 0;
            var result = new TResult[count];
            foreach (var t in c)
            {
                result[pos++] = f(t);
            }
            if (pos != count)
                throw new InvalidOperationException();
            return result;
        }

        public static IEnumerable<T> Proxy<T>(IEnumerable<T> e)
        {
            return new EnumerableProxy<T>(e);
        }

        public static T[] ToArray<T>(IReadOnlyCollection<T> c)
        {
            int count = c.Count, pos = 0;
            T[] a = new T[count];
            foreach (var t in c)
            {
                a[pos++] = t;
            }
            if (pos != count)
                throw new InvalidOperationException();
            return a;
        }

        public static string ToString<T>(IEnumerable<T> c)
        {
            IEnumerator<T> e = c.GetEnumerator();
            if (!e.MoveNext())
                return "[]";

            StringBuilder sb = new StringBuilder("[");
            sb.Append(e.Current);
            while (e.MoveNext())
            {
                sb.Append(", ");
                sb.Append(e.Current);
            }
            sb.Append(']');
            return sb.ToString();
        }
    }
}
