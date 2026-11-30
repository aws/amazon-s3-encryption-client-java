// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.materials;

import software.amazon.encryption.s3.S3EncryptionClientException;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;
import software.amazon.encryption.s3.internal.CryptoFactory;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

/**
 * This keyring can wrap keys with the active keywrap algorithm and
 * unwrap with the active and legacy algorithms for AES keys.
 */
public class AesKeyring extends RawKeyring<SecretKey> {

    private static final String KEY_ALGORITHM = "AES";

    private final SecretKey _wrappingKey;

    private final DecryptDataKeyStrategy _aesStrategy = new DecryptDataKeyStrategy() {

        private static final String KEY_PROVIDER_INFO = "AES";
        private static final String CIPHER_ALGORITHM = "AES";

        @Override
        public boolean isLegacy() {
            return true;
        }

        @Override
        public String keyProviderInfo() {
            return KEY_PROVIDER_INFO;
        }

        @Override
        public byte[] decryptDataKey(DecryptionMaterials materials, byte[] encryptedDataKey) throws GeneralSecurityException {
            // Find the appropriate key material to use for decryption
            SecretKey keyToUse = findKeyMaterialForDecryption(materials, _wrappingKey);

            final Cipher cipher = CryptoFactory.createCipher(CIPHER_ALGORITHM, materials.cryptoProvider());
            cipher.init(Cipher.DECRYPT_MODE, keyToUse);

            return cipher.doFinal(encryptedDataKey);
        }
    };

    private final DecryptDataKeyStrategy _aesWrapStrategy = new DecryptDataKeyStrategy() {

        private static final String KEY_PROVIDER_INFO = "AESWrap";
        private static final String CIPHER_ALGORITHM = "AESWrap";

        @Override
        public boolean isLegacy() {
            return true;
        }

        @Override
        public String keyProviderInfo() {
            return KEY_PROVIDER_INFO;
        }

        @Override
        public byte[] decryptDataKey(DecryptionMaterials materials, byte[] encryptedDataKey) throws GeneralSecurityException {
            // Find the appropriate key material to use for decryption
            SecretKey keyToUse = findKeyMaterialForDecryption(materials, _wrappingKey);

            final Cipher cipher = CryptoFactory.createCipher(CIPHER_ALGORITHM, materials.cryptoProvider());
            cipher.init(Cipher.UNWRAP_MODE, keyToUse);

            Key plaintextKey = cipher.unwrap(encryptedDataKey, CIPHER_ALGORITHM, Cipher.SECRET_KEY);
            return plaintextKey.getEncoded();
        }
    };

    //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    //# The AesKeyring MUST implement the OnEncrypt operation.
    private final DataKeyStrategy _aesGcmStrategy = new DataKeyStrategy() {

        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# - The Key Provider Info MUST be "AES/GCM".
        private static final String KEY_PROVIDER_INFO = "AES/GCM";
        private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
        private static final int IV_LENGTH_BYTES = 12;
        private static final int TAG_LENGTH_BYTES = 16;
        private static final int TAG_LENGTH_BITS = TAG_LENGTH_BYTES * 8;

        @Override
        public boolean isLegacy() {
            return false;
        }

        // Java logs a warning instead of throwing, so existing callers that pass an encryption context keep working.
        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //= type=exception
        //# If the input encryption materials contain a non-empty encryption context, OnEncrypt SHOULD throw an exception.
        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# If throwing an exception would be a breaking change for an existing implementation, OnEncrypt MUST NOT throw solely because the encryption context is non-empty.
        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# If throwing an exception would be a breaking change for an existing implementation, OnEncrypt MUST emit a warning that the encryption context provides no security benefit when using the AesKeyring.
        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# If a non-empty Materials Description was provided on initialization, OnEncrypt MUST set it on the [encryption materials](../structures.md#encryption-materials).
        @Override
        public EncryptionMaterials modifyMaterials(EncryptionMaterials materials) {
            return modifyMaterialsForRawKeyring(materials);
        }

        @Override
        public String keyProviderInfo() {
            return KEY_PROVIDER_INFO;
        }

        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# If the input encryption materials do not contain a plaintext data key, OnEncrypt MUST generate one using a cryptographically secure random number generator.
        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# The generated plaintext data key MUST have the data-key length specified by the algorithm suite in the encryption materials.
        @Override
        public EncryptionMaterials generateDataKey(EncryptionMaterials materials) {
            return defaultGenerateDataKey(materials);
        }

        //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        //# OnEncrypt MUST encrypt the plaintext data key using AES-GCM.
        @Override
        public byte[] encryptDataKey(SecureRandom secureRandom,
                                     EncryptionMaterials materials)
                throws GeneralSecurityException {
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The IV MUST be a fresh 12-byte value generated by a cryptographically secure random number generator for each data key encryption.
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The authentication tag length MUST be 128 bits.
            GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);

            final Cipher cipher = CryptoFactory.createCipher(CIPHER_ALGORITHM, materials.cryptoProvider());
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The cipher key MUST be the configured wrapping key.
            cipher.init(Cipher.ENCRYPT_MODE, _wrappingKey, gcmParameterSpec, secureRandom);

            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The AAD MUST be the UTF-8 encoding of the content-cipher identifier defined by the algorithm suite in the encryption materials.
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //= type=implication
            //# The AesKeyring MUST NOT use the [encryption context](../structures.md#encryption-context) to encrypt the data key.
            byte[] aADBytes;
            if (materials.algorithmSuite().id() == AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.id()) {
                aADBytes = AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.idAsString().getBytes(StandardCharsets.UTF_8);
            } else {
                aADBytes = AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF.cipherName().getBytes(StandardCharsets.UTF_8);
            }
            cipher.updateAAD(aADBytes);
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The plaintext MUST be the plaintext data key in the encryption materials.
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# If AES-GCM encryption does not succeed, OnEncrypt MUST throw an exception.
            byte[] ciphertext = cipher.doFinal(materials.plaintextDataKey());

            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The Ciphertext MUST be a single byte sequence formed by concatenating, in order, the bytes representing the IV, the AES-GCM ciphertext, and the authentication tag.
            // The encrypted data key is the iv prepended to the ciphertext
            byte[] encodedBytes = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, encodedBytes, 0, iv.length);
            System.arraycopy(ciphertext, 0, encodedBytes, iv.length, ciphertext.length);

            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# If AES-GCM encryption succeeds, OnEncrypt MUST add an [encrypted data key](../structures.md#encrypted-data-key) to the output encryption materials.
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# - The Key Provider ID MUST be "S3Keyring".
            //= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            //# OnEncrypt MUST return the output EncryptionMaterials containing the plaintext data key and encrypted data key.
            return encodedBytes;
        }

        @Override
        public byte[] decryptDataKey(DecryptionMaterials materials, byte[] encryptedDataKey) throws GeneralSecurityException {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            byte[] ciphertext = new byte[encryptedDataKey.length - iv.length];

            System.arraycopy(encryptedDataKey, 0, iv, 0, iv.length);
            System.arraycopy(encryptedDataKey, iv.length, ciphertext, 0, ciphertext.length);

            // Find the appropriate key material to use for decryption
            SecretKey keyToUse = findKeyMaterialForDecryption(materials, _wrappingKey);

            GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            final Cipher cipher = CryptoFactory.createCipher(CIPHER_ALGORITHM, materials.cryptoProvider());
            cipher.init(Cipher.DECRYPT_MODE, keyToUse, gcmParameterSpec);

            byte[] aADBytes;
            // For V3 committed algorithms (both GCM 115 and CTR 116), use GCM's suite ID string (115/0x0073)
            if (materials.algorithmSuite().id() == AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.id() ||
                    materials.algorithmSuite().id() == AlgorithmSuite.ALG_AES_256_CTR_HKDF_SHA512_COMMIT_KEY.id()) {
                aADBytes = AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.idAsString().getBytes(StandardCharsets.UTF_8);
            } else {
                aADBytes = AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF.cipherName().getBytes(StandardCharsets.UTF_8);
            }
            cipher.updateAAD(aADBytes);
            return cipher.doFinal(ciphertext);
        }
    };

    private final Map<String, DecryptDataKeyStrategy> decryptDataKeyStrategies = new HashMap<>();

    private AesKeyring(Builder builder) {
        super(builder);

        _wrappingKey = builder._wrappingKey;

        decryptDataKeyStrategies.put(_aesStrategy.keyProviderInfo(), _aesStrategy);
        decryptDataKeyStrategies.put(_aesWrapStrategy.keyProviderInfo(), _aesWrapStrategy);
        decryptDataKeyStrategies.put(_aesGcmStrategy.keyProviderInfo(), _aesGcmStrategy);
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    protected GenerateDataKeyStrategy generateDataKeyStrategy() {
        return _aesGcmStrategy;
    }

    @Override
    protected EncryptDataKeyStrategy encryptDataKeyStrategy() {
        return _aesGcmStrategy;
    }

    @Override
    protected Map<String, DecryptDataKeyStrategy> decryptDataKeyStrategies() {
        return decryptDataKeyStrategies;
    }

    public static class Builder extends RawKeyring.Builder<AesKeyring, Builder, SecretKey> {
        private SecretKey _wrappingKey;

        private Builder() {
            super();
        }

        @Override
        protected Builder builder() {
            return this;
        }

        public Builder wrappingKey(final SecretKey wrappingKey) {
            if (wrappingKey == null) {
                throw new S3EncryptionClientException("Wrapping key cannot be null!");
            }
            if (!wrappingKey.getAlgorithm().equals(KEY_ALGORITHM)) {
                throw new S3EncryptionClientException("Invalid algorithm: " + wrappingKey.getAlgorithm() + ", expecting " + KEY_ALGORITHM);
            }
            _wrappingKey = wrappingKey;
            return builder();
        }

        public AesKeyring build() {
            return new AesKeyring(this);
        }
    }
}
