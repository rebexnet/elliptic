using System;
using System.Collections.Generic;
#if NETSTANDARD1_5
using System.Reflection;
#endif
#if NETSTANDARD2_1 && !NET7_OR_GREATER
using System.Runtime.InteropServices;
#endif

namespace System
{
#if NET20 || NET35 || NET40
    public interface IReadOnlyCollection<T> : IEnumerable<T>
    {
        int Count { get; }
    }

    internal static class ArrayExtensions
    {
        extension(Array)
        {
            public static T[] Empty<T>() => [];
        }
    }
#endif

#if NETSTANDARD2_1 && !NET7_0_OR_GREATER
    internal static class HashCodeExtensions
    {
        public static void AddBytes(this HashCode hashCode, Span<byte> value)
        {
            ReadOnlySpan<int> ints = MemoryMarshal.Cast<byte, int>(value);
            for (int i = 0; i < ints.Length; i++)
            {
                hashCode.Add(ints[i]);
            }

            int remainderOffset = ints.Length * sizeof(int);
            for (int i = remainderOffset; i < value.Length; i++)
            {
                hashCode.Add(value[i]);
            }
        }
    }
#endif

#if NETSTANDARD1_5
    internal static class TypeExtensions
    {
        public static bool IsInstanceOfType(this Type type, object instance)
        {
            if (type == null)
            {
                throw new ArgumentNullException(nameof(type));
            }

            if (instance == null)
            {
                return false;
            }

            var instanceType = instance.GetType();
            return type == instanceType || instanceType.GetTypeInfo().IsSubclassOf(type);
        }
    }

    internal static class MemoryStreamExtensions
    {
        public static byte[] GetBuffer(this System.IO.MemoryStream ms)
        {
            //Warning: When upgrading BouncyCastle, make sure that delegating GetBuffer() to ToArray() is still acceptable!
            return ms.ToArray();
        }
    }
#endif

#if NET20
    public delegate void Action();

    public delegate TOut Func<TOut>();

    public delegate TOut Func<T1, TOut>(T1 arg1);

    public delegate TOut Func<T1, T2, TOut>(T1 arg1, T2 arg2);

    public class Tuple<T1, T2>
    {
        public T1 Item1 { get; private set; }
        public T2 Item2 { get; private set; }

        public Tuple(T1 item1, T2 item2)
        {
            Item1 = item1;
            Item2 = item2;
        }

        public override bool Equals(object obj)
        {
            var item = obj as Tuple<T1, T2>;
            if (item == null)
            {
                return false;
            }

            if (Item1 == null)
            {
                if (item.Item1 != null) return false;
            }
            else
            {
                if (!Item1.Equals(item.Item1)) return false;
            }

            if (Item2 == null)
            {
                if (item.Item2 != null) return false;
            }
            else
            {
                if (!Item2.Equals(item.Item2)) return false;
            }

            return true;
        }

        public override int GetHashCode()
        {
            return Item1.GetHashCode() ^ Item2.GetHashCode();
        }
    }

    public static class Tuple
    {
        internal static Tuple<T1, T2> Create<T1, T2>(T1 item1, T2 item2)
        {
            return new Tuple<T1, T2>(item1, item2);
        }
    }
#endif
}

namespace System.Runtime.CompilerServices
{
#if NET20
    [AttributeUsage(AttributeTargets.Assembly | AttributeTargets.Class | AttributeTargets.Method)]
    internal sealed class ExtensionAttribute : Attribute
    {
    }
#endif

#if NETSTANDARD2_1 && !NET7_OR_GREATER
    internal class Unsafe
    {
        internal static bool AreSame(ref uint a, ref uint b)
        {
            return MemoryMarshal.CreateSpan(ref a, 1) == MemoryMarshal.CreateSpan(ref b, 1);
        }

        internal static bool AreSame(ref ulong a, ref ulong b)
        {
            return MemoryMarshal.CreateSpan(ref a, 1) == MemoryMarshal.CreateSpan(ref b, 1);
        }
    }
#endif
}

#if NETFRAMEWORK
namespace System.Threading
{
    internal class Volatile
    {
        internal static TValue Read<TValue>(ref TValue value) where TValue : class
        {
            return value;
        }
    }
}
#endif

#if NETSTANDARD1_5
namespace System.Runtime.Serialization
{
    internal abstract class StreamingContext
    {
    }

    internal class SerializableAttribute : Attribute
    {
    }

    internal class NonSerializedAttribute : Attribute
    {
    }

    internal class OnDeserializedAttribute : Attribute
    {
    }
}
#endif

namespace System.Numerics
{
#if NETSTANDARD2_1 && !NET7_OR_GREATER
    internal class BitOperations
    {
        internal static int LeadingZeroCount(uint value)
        {
            if (value == 0)
                return 32;

            int count = 0;
            if ((value & 0xFFFF0000) == 0) { count += 16; value <<= 16; }
            if ((value & 0xFF000000) == 0) { count += 8; value <<= 8;  }
            if ((value & 0xF0000000) == 0) { count += 4; value <<= 4;  }
            if ((value & 0xC0000000) == 0) { count += 2; value <<= 2;  }
            if ((value & 0x80000000) == 0) { count += 1; }
            return count;
        }
    }
#endif
}

namespace System.Collections.Concurrent
{
#if NET20 || NET35
    internal class ConcurrentDictionary<TKey, TValue>
    {
        private readonly Dictionary<TKey, TValue> _dictionary = new Dictionary<TKey, TValue>();

        internal void AddOrUpdate(TKey key, TValue addValue, Func<TKey, TValue, TValue> updateValueFactory)
        {
            if (key == null)
                throw new ArgumentNullException("key");

            if (updateValueFactory == null)
                throw new ArgumentNullException("updateValueFactory");

            lock (_dictionary)
            {
                TValue existingValue;
                if (_dictionary.TryGetValue(key, out existingValue))
                {
                    _dictionary[key] = updateValueFactory(key, existingValue);
                }
                else
                {
                    _dictionary.Add(key, addValue);
                }
            }
        }

        internal bool ContainsKey(TKey key)
        {
            if (key == null) throw new ArgumentNullException("key");

            lock (_dictionary)
            {
                return _dictionary.ContainsKey(key);
            }
        }

        internal bool TryAdd(TKey key, TValue value)
        {
            if (key == null)
                throw new ArgumentNullException("key");

            lock (_dictionary)
            {
                if (_dictionary.ContainsKey(key))
                {
                    return false;
                }

                _dictionary.Add(key, value);
                return true;
            }
        }
    }
#endif
}
