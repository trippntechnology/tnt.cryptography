using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace TNT.Cryptography;

/// <summary>
/// Represents a cipher key used by <see cref="CipherAttributes"/>
/// </summary>
public class CipherKey(string encodedValue = "")
{
    /// <summary>
    /// Base64 encoded key
    /// </summary>
    public string EncodedValue { get; set; } = encodedValue;

    /// <summary>
    /// Byte array representing <see cref="EncodedValue"/>
    /// </summary>
    [JsonIgnore]
    public byte[] ByteValue => Convert.FromBase64String(EncodedValue);

    /// <summary>
    /// Default constructor used by deserialization
    /// </summary>
    public CipherKey() : this(string.Empty)
    {
    }

    /// <summary>
    /// Initializes using a password
    /// </summary>
    public CipherKey(string password, int saltSize = 0, int iterations = 2, HashAlgorithmName? hashAlgorithmName = null,
      Enumerations.KeySize keySize = Enumerations.KeySize.Bits256) : this(Convert.ToBase64String(CreateKey(password, saltSize, iterations, hashAlgorithmName, keySize)))
    {
    }

    /// <summary>
    /// Generates a key
    /// </summary>
    /// <param name="password">
    /// Passphrase from which a pseudo-random password will be derived. The derived password will be used 
    /// to generate the encryption key. Passphrase can be any string. In this example we assume that this 
    /// passphrase is an ASCII string.</param>
    /// <param name="saltSize">
    /// Salt value used along with passphrase to generate password. Salt can be any string. In this example 
    /// we assume that salt is an ASCII string.
    /// </param>
    /// <param name="iterations">
    /// Number of iterations used to generate password. One or two iterations should be enough. (Default: 2)
    /// </param>
    /// <param name="hashAlgorithmName">
    /// Hash algorithm used to generate password. Allowed values are: "MD5" and "SHA1". SHA1 hashes are a bit 
    /// slower, but more secure than MD5 hashes. (Default: SHA1)
    /// </param>
    /// <param name="keySize">
    /// Size of encryption key in bits. Allowed values are: 128, 192, and 256. Longer keys are more secure than 
    /// shorter keys. (Default: Bits256)
    /// </param>
    /// <returns><see cref="byte"/> array representing the key</returns>
    public static byte[] CreateKey(string password, int saltSize = 0, int iterations = 2, HashAlgorithmName? hashAlgorithmName = null,
      Enumerations.KeySize keySize = Enumerations.KeySize.Bits256)
    {
        HashAlgorithmName hashAlgorithm = hashAlgorithmName ?? HashAlgorithmName.SHA1;

        // Create salt if saltSize was specified
        byte[] salt = saltSize > 0 ? RandomNumberGenerator.GetBytes(saltSize) : [];

        // Derive the key using PBKDF2
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, hashAlgorithm, (int)keySize / 8);
    }

    /// <summary>
    /// Creates a <see cref="CipherKey"/> from a password
    /// </summary>
    /// <param name="password">
    /// Passphrase from which a pseudo-random password will be derived. The derived password will be used 
    /// to generate the encryption key. Passphrase can be any string. In this example we assume that this 
    /// passphrase is an ASCII string.</param>
    /// <param name="saltSize">
    /// Salt value used along with passphrase to generate password. Salt can be any string. In this example 
    /// we assume that salt is an ASCII string.
    /// </param>
    /// <param name="iterations">
    /// Number of iterations used to generate password. One or two iterations should be enough. (Default: 2)
    /// </param>
    /// <param name="hashAlgorithmName">
    /// Hash algorithm used to generate password. Allowed values are: "MD5" and "SHA1". SHA1 hashes are a bit 
    /// slower, but more secure than MD5 hashes. (Default: SHA1)
    /// </param>
    /// <param name="keySize">
    /// Size of encryption key in bits. Allowed values are: 128, 192, and 256. Longer keys are more secure than 
    /// shorter keys. (Default: Bits256)
    /// </param>
    /// <returns>A new <see cref="CipherKey"/> instance</returns>
    public static CipherKey Create(string password, int saltSize = 0, int iterations = 2, HashAlgorithmName? hashAlgorithmName = null,
    Enumerations.KeySize keySize = Enumerations.KeySize.Bits256)
    {
        var bytes = CreateKey(password, saltSize, iterations, hashAlgorithmName, keySize);
        return new CipherKey(Convert.ToBase64String(bytes));
    }
}