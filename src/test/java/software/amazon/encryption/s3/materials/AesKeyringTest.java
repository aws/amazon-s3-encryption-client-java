// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.materials;

import org.junitpioneer.jupiter.RetryingTest;
import software.amazon.encryption.s3.S3EncryptionClientException;

import static org.junit.jupiter.api.Assertions.assertThrows;

public class AesKeyringTest {

    //= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    //= type=test
    //# If the caller provides a null wrapping key, the AesKeyring MUST throw an exception.
    @RetryingTest(3)
    public void testAesKeyringWithNullWrappingKeyFails() {
        assertThrows(S3EncryptionClientException.class, () -> AesKeyring.builder().wrappingKey(null));
    }

    @RetryingTest(3)
    public void buildAesKeyringWithNullSecureRandomFails() {
        assertThrows(S3EncryptionClientException.class, () -> AesKeyring.builder().secureRandom(null));
    }

    @RetryingTest(3)
    public void buildAesKeyringWithNullDataKeyGeneratorFails() {
        assertThrows(S3EncryptionClientException.class, () -> AesKeyring.builder().dataKeyGenerator(null));
    }
}
