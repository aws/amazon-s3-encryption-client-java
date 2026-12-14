// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3;

import com.amazonaws.AmazonClientException;
import com.amazonaws.services.s3.AmazonS3Encryption;
import com.amazonaws.services.s3.AmazonS3EncryptionClient;
import com.amazonaws.services.s3.AmazonS3EncryptionClientV2;
import com.amazonaws.services.s3.AmazonS3EncryptionV2;
import com.amazonaws.services.s3.model.CryptoConfiguration;
import com.amazonaws.services.s3.model.CryptoConfigurationV2;
import com.amazonaws.services.s3.model.CryptoMode;
import com.amazonaws.services.s3.model.CryptoStorageMode;
import com.amazonaws.services.s3.model.EncryptedGetObjectRequest;
import com.amazonaws.services.s3.model.EncryptionMaterials;
import com.amazonaws.services.s3.model.EncryptionMaterialsProvider;
import com.amazonaws.services.s3.model.StaticEncryptionMaterialsProvider;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junitpioneer.jupiter.RetryingTest;
import software.amazon.awssdk.core.ResponseBytes;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.protocols.jsoncore.JsonNode;
import software.amazon.awssdk.protocols.jsoncore.JsonNodeParser;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;
import software.amazon.encryption.s3.internal.InstructionFileConfig;
import software.amazon.encryption.s3.internal.ReEncryptInstructionFileRequest;
import software.amazon.encryption.s3.internal.ReEncryptInstructionFileResponse;
import software.amazon.encryption.s3.materials.AesKeyring;
import software.amazon.encryption.s3.materials.MaterialsDescription;
import software.amazon.encryption.s3.materials.PartialRsaKeyPair;
import software.amazon.encryption.s3.materials.RsaKeyring;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static software.amazon.encryption.s3.S3EncryptionClient.withCustomInstructionFileSuffix;
import static software.amazon.encryption.s3.utils.S3EncryptionClientTestResources.BUCKET;
import static software.amazon.encryption.s3.utils.S3EncryptionClientTestResources.appendTestSuffix;
import static software.amazon.encryption.s3.utils.S3EncryptionClientTestResources.deleteObject;

public class S3EncryptionClientReEncryptInstructionFileTest {

    private static SecretKey AES_KEY;
    private static SecretKey AES_KEY_TWO;
    private static KeyPair RSA_KEY_PAIR;
    private static KeyPair RSA_KEY_PAIR_TWO;

    @BeforeAll
    public static void setUp() throws NoSuchAlgorithmException {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        AES_KEY = keyGen.generateKey();
        AES_KEY_TWO = keyGen.generateKey();

        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA");
        keyPairGen.initialize(2048);
        RSA_KEY_PAIR = keyPairGen.generateKeyPair();
        RSA_KEY_PAIR_TWO = keyPairGen.generateKeyPair();
    }

    @RetryingTest(3)
    public void testAesReEncryptInstructionFileFailsWithV2NonCommittingAlgorithmMismatch() {
        final String objectKey = appendTestSuffix(
                "v2-algorithm-mismatch-test"
        );
        final String input = "Testing re-encryption failure with V2 non-committing algorithm mismatch";

        // Create object with V2 encryption client (non-committing algorithm)
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("version", "v2").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v2Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        v2Client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        // Try to re-encrypt with V3 client (committing algorithm) - should fail
        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("version", "v3").build()
                )
                .build();

        S3EncryptionClient v3Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .commitmentPolicy(CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptRequest = ReEncryptInstructionFileRequest
                .builder()
                .bucket(BUCKET)
                .key(objectKey)
                .newKeyring(newKeyring)
                .build();

        try {
            v3Client.reEncryptInstructionFile(reEncryptRequest);
            fail("Expected S3EncryptionClientException for V2 algorithm mismatch");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Given object is encrypted with non-committing encryption algorithm"));
            assertTrue(e.getMessage().contains("ALG_AES_256_GCM_IV12_TAG16_NO_KDF"));
            assertTrue(e.getMessage().contains("FORBID_ENCRYPT_ALLOW_DECRYPT"));
        }

        deleteObject(BUCKET, objectKey, v2Client);
    }


    @RetryingTest(3)
    public void testReEncryptInstructionFileFailsWithV3CommittingAlgorithmMismatch() {
        final String objectKey = appendTestSuffix(
                "v3-algorithm-mismatch-test"
        );
        final String input = "Testing re-encryption failure with V3 committing algorithm mismatch";

        // Create object with V3 encryption client (committing algorithm)
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("version", "v3").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .commitmentPolicy(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        v3Client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        // Try to re-encrypt with V2 client (non-committing algorithm) - should fail
        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("version", "v2").build()
                )
                .build();

        S3EncryptionClient v2Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptRequest = ReEncryptInstructionFileRequest
                .builder()
                .bucket(BUCKET)
                .key(objectKey)
                .newKeyring(newKeyring)
                .build();

        try {
            v2Client.reEncryptInstructionFile(reEncryptRequest);
            fail("Expected S3EncryptionClientException for V3 algorithm mismatch");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Given object is encrypted with a committing encryption algorithm"));
            assertTrue(e.getMessage().contains("REQUIRE_ENCRYPT_ALLOW_DECRYPT"));
            assertTrue(e.getMessage().contains("REQUIRE_ENCRYPT_REQUIRE_DECRYPT"));
        }

        deleteObject(BUCKET, objectKey, v3Client);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileFailsWithLegacyAlgorithm() {
        final String objectKey = appendTestSuffix(
                "legacy-algorithm-mismatch-test"
        );
        final String input = "Testing re-encryption failure with legacy algorithm";

        // Create object with V1 client (legacy algorithm)
        EncryptionMaterialsProvider materialsProvider = new StaticEncryptionMaterialsProvider(
                new EncryptionMaterials(AES_KEY)
                        .addDescription("version", "v1")
        );
        // Create Keyring with Existing Materials
        AesKeyring oldKeyring = AesKeyring.builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .build();

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        // Try to re-encrypt with V3 client - should fail with legacy algorithm error
        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("version", "v3").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .commitmentPolicy(CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptRequest = ReEncryptInstructionFileRequest
                .builder()
                .bucket(BUCKET)
                .key(objectKey)
                .newKeyring(newKeyring)
                .build();

        try {
            v3Client.reEncryptInstructionFile(reEncryptRequest);
            fail("Expected S3EncryptionClientException for legacy algorithm");
        } catch (S3EncryptionClientException e) {
            System.out.println(e.getMessage());
            assertTrue(e.getMessage().contains("Given object is encrypted with legacy content encryption algorithm: AES/CBC/PKCS5Padding."));
            assertTrue(e.getMessage().contains("To re-encrypt the data key, configure the client with encryptionAlgorithm ALG_AES_256_GCM_IV12_TAG16_NO_KDF and commitmentPolicy FORBID_ENCRYPT_ALLOW_DECRYPT"));
            assertTrue(e.getMessage().contains("and enable legacy unauthenticated modes to use legacy content decryption."));
        }

        deleteObject(BUCKET, objectKey, v3Client);
    }

    @RetryingTest(3)
    public void testAesReEncryptInstructionFileFailsWithSameMaterialsDescription() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-with-same-materials-description-test"
        );
        final String input =
                "Testing re-encryption of instruction file with AES Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        try {
            client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            throw new RuntimeException("Expected failure");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains("New keyring must have new materials description!")
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileClosesGetObjectStream() throws IOException {
        AesKeyring keyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .build();

        // Intentionally return no instruction file so re-encryption stops right after the GetObject stream is closed
        S3Client instructionFileClient = mock(S3Client.class);
        when(instructionFileClient.getObject(any(GetObjectRequest.class)))
                .thenThrow(NoSuchKeyException.builder().build());

        S3EncryptionClient client = spy(S3EncryptionClient
                .builderV4()
                .keyring(keyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(instructionFileClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build());

        final String objectKey = appendTestSuffix(
                "re-encrypt-instruction-file-closes-get-object-stream-test"
        );

        // Mock GetObject response stream
        ByteArrayInputStream objectStream = spy(new ByteArrayInputStream(new byte[0]));
        ResponseInputStream<GetObjectResponse> responseInputStream =
                new ResponseInputStream<>(GetObjectResponse.builder().build(), objectStream);
        doReturn(responseInputStream).when(client).getObject(any(GetObjectRequest.class));

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(keyring)
                        .build();

        // Instruction file is missing so re-encryption fails, but the GetObject stream should still be closed
        try {
            client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            throw new RuntimeException("Expected failure");
        } catch (S3EncryptionClientException e) {
            verify(objectStream).close();
        }
    }

    @RetryingTest(3)
    public void testRsaReEncryptInstructionFileWithCustomSuffixFailsWithSameMaterialsDescription() {
        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-with-custom-suffix-and-same-materials-description-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .newKeyring(thirdPartyKeyring)
                        .build();

        try {
            client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            throw new RuntimeException("Expected failure");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains("New keyring must have new materials description!")
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testAesReEncryptInstructionFileRejectsCustomInstructionFileSuffix() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-with-custom-suffix-test"
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        try {
            ReEncryptInstructionFileRequest
                    .builder()
                    .bucket(BUCKET)
                    .key(objectKey)
                    .newKeyring(newKeyring)
                    .instructionFileSuffix("custom-suffix")
                    .build();
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Custom Instruction file suffix is only applicable for RSA keyring!"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileFailsWhenInstructionFilePutNotEnabled() {
        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring oldKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file"
        );

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Instruction file put operations must be enabled to re-encrypt instruction files"
                            )
            );
        }
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFile() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient s3Client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-test"
        );
        final String input =
                "Testing re-encryption of instruction file with AES Keyring";

        s3Client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String instructionFileContent = instructionFile.asUtf8String();
        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFileContent);

        String originalEncryptedDataKeyAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String originalEncryptedDataKey = instructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode originalMatDescNode = parser.parse(
                instructionFileNode.asObject().get("x-amz-m").asString()
        );
        assertEquals(
                "no",
                originalMatDescNode.asObject().get("rotated").asString()
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        //= specification/s3-encryption/client.md#optional-api-operations
        //= type=test
        //# - ReEncryptInstructionFile MAY be implemented by the S3EC.
        //= specification/s3-encryption/client.md#optional-api-operations
        //= type=test
        //# - ReEncryptInstructionFile MUST decrypt the instruction file's encrypted data key for the given object using the client's CMM.
        //= specification/s3-encryption/data-format/metadata-strategy.md#instruction-file
        //= type=test
        //# The S3EC MAY support re-encryption/key rotation via Instruction Files.
        ReEncryptInstructionFileResponse response = s3Client.reEncryptInstructionFile(
                reEncryptInstructionFileRequest
        );

        assertEquals(BUCKET, response.bucket());
        assertEquals(objectKey, response.key());
        assertEquals("instruction", response.instructionFileSuffix());

        S3Client rotatedWrappedClient = S3Client.create();

        S3EncryptionClient rotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(rotatedWrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        try {
            s3Client.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(BUCKET).key(objectKey).build()
            );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to AES/GCM unwrap"));
        }

        ResponseBytes<GetObjectResponse> getResponse =
                rotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, getResponse.asUtf8String());

        ResponseBytes<GetObjectResponse> reEncryptedInstructionFile =
                rotatedWrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String newInstructionFileContent =
                reEncryptedInstructionFile.asUtf8String();
        JsonNode newInstructionFileNode = parser.parse(newInstructionFileContent);

        String postReEncryptionEncryptedDataKeyAlgorithm = newInstructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String postReEncryptionEncryptedDataKey = newInstructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode postReEncryptionMatDescNode = parser.parse(
                newInstructionFileNode.asObject().get("x-amz-m").asString()
        );

        //= specification/s3-encryption/client.md#optional-api-operations
        //= type=test
        //# - ReEncryptInstructionFile MUST re-encrypt the plaintext data key with a provided keyring.
        assertEquals(
                "yes",
                postReEncryptionMatDescNode.asObject().get("rotated").asString()
        );
        assertEquals(
                originalEncryptedDataKeyAlgorithm,
                postReEncryptionEncryptedDataKeyAlgorithm
        );
        //= specification/s3-encryption/client.md#optional-api-operations
        //= type=test
        //# - ReEncryptInstructionFile MUST re-encrypt the plaintext data key with a provided keyring.
        assertNotEquals(originalEncryptedDataKey, postReEncryptionEncryptedDataKey);

        deleteObject(BUCKET, objectKey, s3Client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFile() {
        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring oldKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String instructionFileContent = instructionFile.asUtf8String();
        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFileContent);

        String originalEncryptedDataKeyAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String originalEncryptedDataKey = instructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode originalMatDescNode = parser.parse(
                instructionFileNode.asObject().get("x-amz-m").asString()
        );
        assertEquals(
                "no",
                originalMatDescNode.asObject().get("rotated").asString()
        );

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response = client.reEncryptInstructionFile(
                reEncryptInstructionFileRequest
        );

        assertEquals(BUCKET, response.bucket());
        assertEquals(objectKey, response.key());
        assertEquals("instruction", response.instructionFileSuffix());
        assertFalse(response.enforceRotation());

        S3Client rotatedWrappedClient = S3Client.create();

        S3EncryptionClient rotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(rotatedWrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        try {
            client.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(BUCKET).key(objectKey).build()
            );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to RSA-OAEP-SHA1 unwrap"));
        }

        ResponseBytes<GetObjectResponse> getResponse =
                rotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, getResponse.asUtf8String());

        ResponseBytes<GetObjectResponse> reEncryptedInstructionFile =
                rotatedWrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String newInstructionFileContent =
                reEncryptedInstructionFile.asUtf8String();
        JsonNode newInstructionFileNode = parser.parse(newInstructionFileContent);

        String postReEncryptionEncryptedDataKeyAlgorithm = newInstructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String postReEncryptionEncryptedDataKey = newInstructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode postReEncryptionMatDescNode = parser.parse(
                newInstructionFileNode.asObject().get("x-amz-m").asString()
        );

        assertEquals(
                "yes",
                postReEncryptionMatDescNode.asObject().get("rotated").asString()
        );
        assertEquals(
                originalEncryptedDataKeyAlgorithm,
                postReEncryptionEncryptedDataKeyAlgorithm
        );
        assertNotEquals(originalEncryptedDataKey, postReEncryptionEncryptedDataKey);

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testV4TransitionAesKeyringReEncryptInstructionFile() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-test"
        );
        final String input =
                "Testing re-encryption of instruction file with AES Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String instructionFileContent = instructionFile.asUtf8String();
        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFileContent);

        String originalIv = instructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String originalEncryptedDataKeyAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String originalEncryptedDataKey = instructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode originalMatDescNode = parser.parse(
                instructionFileNode.asObject().get("x-amz-matdesc").asString()
        );
        assertEquals(
                "no",
                originalMatDescNode.asObject().get("rotated").asString()
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response = client.reEncryptInstructionFile(
                reEncryptInstructionFileRequest
        );

        assertEquals(BUCKET, response.bucket());
        assertEquals(objectKey, response.key());
        assertEquals("instruction", response.instructionFileSuffix());
        assertFalse(response.enforceRotation());

        S3Client rotatedWrappedClient = S3Client.create();

        S3EncryptionClient rotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(rotatedWrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        try {
            client.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(BUCKET).key(objectKey).build()
            );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to AES/GCM unwrap"));
        }

        ResponseBytes<GetObjectResponse> getResponse =
                rotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, getResponse.asUtf8String());

        ResponseBytes<GetObjectResponse> reEncryptedInstructionFile =
                rotatedWrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String newInstructionFileContent =
                reEncryptedInstructionFile.asUtf8String();
        JsonNode newInstructionFileNode = parser.parse(newInstructionFileContent);

        String postReEncryptionIv = newInstructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String postReEncryptionEncryptedDataKeyAlgorithm = newInstructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String postReEncryptionEncryptedDataKey = newInstructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode postReEncryptionMatDescNode = parser.parse(
                newInstructionFileNode.asObject().get("x-amz-matdesc").asString()
        );

        assertEquals(
                "yes",
                postReEncryptionMatDescNode.asObject().get("rotated").asString()
        );
        assertEquals(originalIv, postReEncryptionIv);
        assertEquals(
                originalEncryptedDataKeyAlgorithm,
                postReEncryptionEncryptedDataKeyAlgorithm
        );
        assertNotEquals(originalEncryptedDataKey, postReEncryptionEncryptedDataKey);

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testV4TransitionRsaKeyringReEncryptInstructionFile() {
        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring oldKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String instructionFileContent = instructionFile.asUtf8String();
        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFileContent);

        String originalIv = instructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String originalEncryptedDataKeyAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String originalEncryptedDataKey = instructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode originalMatDescNode = parser.parse(
                instructionFileNode.asObject().get("x-amz-matdesc").asString()
        );
        assertEquals(
                "no",
                originalMatDescNode.asObject().get("rotated").asString()
        );

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response = client.reEncryptInstructionFile(
                reEncryptInstructionFileRequest
        );

        assertEquals(BUCKET, response.bucket());
        assertEquals(objectKey, response.key());
        assertEquals("instruction", response.instructionFileSuffix());
        assertFalse(response.enforceRotation());

        S3Client rotatedWrappedClient = S3Client.create();

        S3EncryptionClient rotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(rotatedWrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        try {
            client.getObjectAsBytes(
                    GetObjectRequest.builder().bucket(BUCKET).key(objectKey).build()
            );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to RSA-OAEP-SHA1 unwrap"));
        }

        ResponseBytes<GetObjectResponse> getResponse =
                rotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, getResponse.asUtf8String());

        ResponseBytes<GetObjectResponse> reEncryptedInstructionFile =
                rotatedWrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        String newInstructionFileContent =
                reEncryptedInstructionFile.asUtf8String();
        JsonNode newInstructionFileNode = parser.parse(newInstructionFileContent);

        String postReEncryptionIv = newInstructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String postReEncryptionEncryptedDataKeyAlgorithm = newInstructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String postReEncryptionEncryptedDataKey = newInstructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode postReEncryptionMatDescNode = parser.parse(
                newInstructionFileNode.asObject().get("x-amz-matdesc").asString()
        );

        assertEquals(
                "yes",
                postReEncryptionMatDescNode.asObject().get("rotated").asString()
        );
        assertEquals(originalIv, postReEncryptionIv);
        assertEquals(
                originalEncryptedDataKeyAlgorithm,
                postReEncryptionEncryptedDataKeyAlgorithm
        );
        assertNotEquals(originalEncryptedDataKey, postReEncryptionEncryptedDataKey);

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffix() {
        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-with-custom-suffix-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        //= specification/s3-encryption/data-format/metadata-strategy.md#instruction-file
                        //= type=test
                        //# The S3EC MUST NOT support providing a custom Instruction File suffix on ordinary writes; custom suffixes MUST only be used during re-encryption.
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .newKeyring(thirdPartyKeyring)
                        .build();

        S3EncryptionClient thirdPartyClient = S3EncryptionClient
                .builderV4()
                .keyring(thirdPartyKeyring)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileResponse reEncryptInstructionFileResponse =
                client.reEncryptInstructionFile(reEncryptInstructionFileRequest);

        assertEquals(BUCKET, reEncryptInstructionFileResponse.bucket());
        assertEquals(objectKey, reEncryptInstructionFileResponse.key());
        assertEquals(
                "third-party-access-instruction-file",
                reEncryptInstructionFileResponse.instructionFileSuffix()
        );
        assertFalse(reEncryptInstructionFileResponse.enforceRotation());

        ResponseBytes<GetObjectResponse> clientInstructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();

        String clientInstructionFileContent = clientInstructionFile.asUtf8String();

        JsonNode clientInstructionFileNode = parser.parse(
                clientInstructionFileContent
        );

        String clientEncryptedDataKeyAlgorithm = clientInstructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String clientEncryptedDataKey = clientInstructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode clientMatDescNode = parser.parse(
                clientInstructionFileNode.asObject().get("x-amz-m").asString()
        );
        assertEquals(
                "yes",
                clientMatDescNode.asObject().get("isOwner").asString()
        );
        assertEquals(
                "admin",
                clientMatDescNode.asObject().get("access-level").asString()
        );

        ResponseBytes<GetObjectResponse> thirdPartyInstFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                //= specification/s3-encryption/data-format/metadata-strategy.md#instruction-file
                                //= type=test
                                //# The S3EC SHOULD support providing a custom Instruction File suffix on GetObject requests, regardless of whether or not re-encryption is supported.
                                .key(objectKey + ".third-party-access-instruction-file")
                                .build()
                );

        String thirdPartyInstructionFileContent = thirdPartyInstFile.asUtf8String();
        JsonNode thirdPartyInstructionFileNode = parser.parse(
                thirdPartyInstructionFileContent
        );

        String thirdPartyEncryptedDataKeyAlgorithm = thirdPartyInstructionFileNode
                .asObject()
                .get("x-amz-w")
                .asString();
        String thirdPartyEncryptedDataKey = thirdPartyInstructionFileNode
                .asObject()
                .get("x-amz-3")
                .asString();
        JsonNode thirdPartyMatDescNode = parser.parse(
                thirdPartyInstructionFileNode.asObject().get("x-amz-m").asString()
        );
        assertEquals(
                "no",
                thirdPartyMatDescNode.asObject().get("isOwner").asString()
        );
        assertEquals(
                "user",
                thirdPartyMatDescNode.asObject().get("access-level").asString()
        );

        assertEquals(
                clientEncryptedDataKeyAlgorithm,
                thirdPartyEncryptedDataKeyAlgorithm
        );
        assertNotEquals(clientEncryptedDataKey, thirdPartyEncryptedDataKey);

        try {
            ResponseBytes<GetObjectResponse> thirdPartyDecryptObject =
                    thirdPartyClient.getObjectAsBytes(builder ->
                            builder.bucket(BUCKET).key(objectKey).build()
                    );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to RSA-OAEP-SHA1 unwrap"));
        }

        ResponseBytes<GetObjectResponse> thirdPartyDecryptedObject =
                thirdPartyClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey)
                                .overrideConfiguration(
                                        withCustomInstructionFileSuffix(
                                                ".third-party-access-instruction-file"
                                        )
                                )
                                .build()
                );

        assertEquals(input, thirdPartyDecryptedObject.asUtf8String());

        ResponseBytes<GetObjectResponse> clientDecryptedObject =
                client.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, clientDecryptedObject.asUtf8String());

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testV4TransitionRsaKeyringReEncryptInstructionFileWithCustomSuffix() {
        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-with-custom-suffix-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .newKeyring(thirdPartyKeyring)
                        .build();

        S3EncryptionClient thirdPartyClient = S3EncryptionClient
                .builderV4()
                .keyring(thirdPartyKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileResponse reEncryptInstructionFileResponse =
                client.reEncryptInstructionFile(reEncryptInstructionFileRequest);

        assertEquals(BUCKET, reEncryptInstructionFileResponse.bucket());
        assertEquals(objectKey, reEncryptInstructionFileResponse.key());
        assertEquals(
                "third-party-access-instruction-file",
                reEncryptInstructionFileResponse.instructionFileSuffix()
        );
        assertFalse(reEncryptInstructionFileResponse.enforceRotation());

        ResponseBytes<GetObjectResponse> clientInstructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();

        String clientInstructionFileContent = clientInstructionFile.asUtf8String();

        JsonNode clientInstructionFileNode = parser.parse(
                clientInstructionFileContent
        );
        String clientIv = clientInstructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String clientEncryptedDataKeyAlgorithm = clientInstructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String clientEncryptedDataKey = clientInstructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode clientMatDescNode = parser.parse(
                clientInstructionFileNode.asObject().get("x-amz-matdesc").asString()
        );

        assertEquals("yes", clientMatDescNode.asObject().get("isOwner").asString());
        assertEquals(
                "admin",
                clientMatDescNode.asObject().get("access-level").asString()
        );

        ResponseBytes<GetObjectResponse> thirdPartyInstFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey + ".third-party-access-instruction-file")
                                .build()
                );

        String thirdPartyInstructionFileContent = thirdPartyInstFile.asUtf8String();
        JsonNode thirdPartyInstructionFileNode = parser.parse(
                thirdPartyInstructionFileContent
        );
        String thirdPartyIv = thirdPartyInstructionFileNode
                .asObject()
                .get("x-amz-iv")
                .asString();
        String thirdPartyEncryptedDataKeyAlgorithm = thirdPartyInstructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        String thirdPartyEncryptedDataKey = thirdPartyInstructionFileNode
                .asObject()
                .get("x-amz-key-v2")
                .asString();
        JsonNode thirdPartyMatDescNode = parser.parse(
                thirdPartyInstructionFileNode.asObject().get("x-amz-matdesc").asString()
        );
        assertEquals(
                "no",
                thirdPartyMatDescNode.asObject().get("isOwner").asString()
        );
        assertEquals(
                "user",
                thirdPartyMatDescNode.asObject().get("access-level").asString()
        );

        assertEquals(clientIv, thirdPartyIv);
        assertEquals(
                clientEncryptedDataKeyAlgorithm,
                thirdPartyEncryptedDataKeyAlgorithm
        );
        assertNotEquals(clientEncryptedDataKey, thirdPartyEncryptedDataKey);

        try {
            ResponseBytes<GetObjectResponse> thirdPartyDecryptObject =
                    thirdPartyClient.getObjectAsBytes(builder ->
                            builder.bucket(BUCKET).key(objectKey).build()
                    );
            throw new RuntimeException("Expected exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(e.getMessage().contains("Unable to RSA-OAEP-SHA1 unwrap"));
        }

        ResponseBytes<GetObjectResponse> thirdPartyDecryptedObject =
                thirdPartyClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey)
                                .overrideConfiguration(
                                        withCustomInstructionFileSuffix(
                                                ".third-party-access-instruction-file"
                                        )
                                )
                                .build()
                );

        assertEquals(input, thirdPartyDecryptedObject.asUtf8String());

        ResponseBytes<GetObjectResponse> clientDecryptedObject =
                client.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, clientDecryptedObject.asUtf8String());

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileV2AesToV3() {
        final String input =
                "Testing re-encryption of instruction file with AES keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-aes-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY).addDescription("rotated", "no")
                );

        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY_TWO).addDescription("rotated", "yes")
                );

        CryptoConfigurationV2 newCryptoConfig = new CryptoConfigurationV2(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2RotatedClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterialsProvider(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, v3DecryptObject.asUtf8String());

        String v2DecryptObject = v2RotatedClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v2DecryptObject);

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileWithCustomSuffixV2RsaToV3()
            throws IOException {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        S3EncryptionClient v3ThirdPartyClient = S3EncryptionClient
                .builderV4()
                .keyring(thirdPartyKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider thirdPartyMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("isOwner", "no")
                                .addDescription("access-level", "user")
                );

        CryptoConfigurationV2 thirdPartyCryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2ThirdPartyRotatedClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(thirdPartyCryptoConfig)
                .withEncryptionMaterialsProvider(thirdPartyMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3OriginalClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, v3DecryptObject.asUtf8String());

        String v2DecryptObject = v2OriginalClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v2DecryptObject);

        ResponseBytes<GetObjectResponse> thirdPartyDecryptedObject =
                v3ThirdPartyClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey)
                                .overrideConfiguration(
                                        withCustomInstructionFileSuffix(
                                                ".third-party-access-instruction-file"
                                        )
                                )
                                .build()
                );

        assertEquals(input, thirdPartyDecryptedObject.asUtf8String());

        EncryptedGetObjectRequest request = new EncryptedGetObjectRequest(
                BUCKET,
                objectKey
        )
                .withInstructionFileSuffix("third-party-access-instruction-file");

        String v2ThirdPartyDecryptObject = IOUtils.toString(
                v2ThirdPartyRotatedClient.getObject(request).getObjectContent(),
                StandardCharsets.UTF_8
        );
        assertEquals(input, v2ThirdPartyDecryptObject);

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileV2RsaToV3() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR).addDescription("rotated", "no")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("rotated", "yes")
                );

        CryptoConfigurationV2 newCryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2RotatedClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterialsProvider(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, v3DecryptObject.asUtf8String());

        String v2DecryptObject = v2RotatedClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v2DecryptObject);

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileUpgradesV1AesToV3() {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 AES to V3";
        final String objectKey = appendTestSuffix(
                "v1-aes-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY_TWO)
                                .addDescription("rotated", "yes")
                                .addDescription("isLegacy", "no")
                );

        CryptoConfiguration newCryptoConfig = new CryptoConfiguration(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1RotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterials(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );
        assertEquals(input, v3DecryptObject.asUtf8String());

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFile.asUtf8String());
        String wrappingAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        assertEquals("AES/GCM", wrappingAlgorithm);

        String v1DecryptObject = v1RotatedClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v1DecryptObject);

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileWithCustomSuffixUpgradesV1RsaToV3()
            throws IOException {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 RSA to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        S3EncryptionClient v3ThirdPartyClient = S3EncryptionClient
                .builderV4()
                .keyring(thirdPartyKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider thirdPartyMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("isOwner", "no")
                                .addDescription("access-level", "user")
                );

        CryptoConfiguration thirdPartyCryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1ThirdPartyRotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(thirdPartyCryptoConfig)
                .withEncryptionMaterials(thirdPartyMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3OriginalClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );
        assertEquals(input, v3DecryptObject.asUtf8String());

        String v2DecryptObject = v1OriginalClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v2DecryptObject);

        ResponseBytes<GetObjectResponse> thirdPartyDecryptedObject =
                v3ThirdPartyClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey)
                                .overrideConfiguration(
                                        withCustomInstructionFileSuffix(
                                                ".third-party-access-instruction-file"
                                        )
                                )
                                .build()
                );

        assertEquals(input, thirdPartyDecryptedObject.asUtf8String());

        EncryptedGetObjectRequest request = new EncryptedGetObjectRequest(
                BUCKET,
                objectKey
        )
                .withInstructionFileSuffix("third-party-access-instruction-file");

        String v1ThirdPartyDecryptObject = IOUtils.toString(
                v1ThirdPartyRotatedClient.getObject(request).getObjectContent(),
                StandardCharsets.UTF_8
        );
        assertEquals(input, v1ThirdPartyDecryptObject);

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileUpgradesV1RsaToV3() {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 RSA to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("rotated", "yes")
                                .addDescription("isLegacy", "no")
                );

        CryptoConfiguration newCryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1RotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterials(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, v3DecryptObject.asUtf8String());

        String v1DecryptObject = v1RotatedClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v1DecryptObject);

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFile.asUtf8String());
        String wrappingAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        assertEquals("RSA-OAEP-SHA1", wrappingAlgorithm);

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileUpgradesV1AesEncryptionOnlyToV3() {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 Encryption Only AES to V3";
        final String objectKey = appendTestSuffix(
                "v1-aes-encryption-only-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY_TWO)
                                .addDescription("rotated", "yes")
                                .addDescription("isLegacy", "no")
                );

        CryptoConfiguration newCryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1RotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterials(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );
        assertEquals(input, v3DecryptObject.asUtf8String());

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFile.asUtf8String());
        String wrappingAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        assertEquals("AES/GCM", wrappingAlgorithm);

        try {
            String v1DecryptObject = v1RotatedClient.getObjectAsString(
                    BUCKET,
                    objectKey
            );
            throw new RuntimeException(
                    "V1 client with EncryptionOnly cannot decrypt content after V3 re-encryption due to AES/GCM algorithm upgrade"
            );
        } catch (AmazonClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "An exception was thrown when attempting to decrypt the Content Encryption Key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileWithCustomSuffixUpgradesV1RsaEncryptionOnlyToV3()
            throws IOException {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 Encryption Only RSA to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-encryption-only-to-v3-re-encrypt-instruction-file-with-custom-suffix-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        S3EncryptionClient v3ThirdPartyClient = S3EncryptionClient
                .builderV4()
                .keyring(thirdPartyKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider thirdPartyMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("isOwner", "no")
                                .addDescription("access-level", "user")
                );

        CryptoConfiguration thirdPartyCryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1ThirdPartyRotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(thirdPartyCryptoConfig)
                .withEncryptionMaterials(thirdPartyMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3OriginalClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );
        assertEquals(input, v3DecryptObject.asUtf8String());

        String v1DecryptObject = v1OriginalClient.getObjectAsString(
                BUCKET,
                objectKey
        );
        assertEquals(input, v1DecryptObject);

        ResponseBytes<GetObjectResponse> thirdPartyDecryptedObject =
                v3ThirdPartyClient.getObjectAsBytes(builder ->
                        builder
                                .bucket(BUCKET)
                                .key(objectKey)
                                .overrideConfiguration(
                                        withCustomInstructionFileSuffix(
                                                ".third-party-access-instruction-file"
                                        )
                                )
                                .build()
                );

        assertEquals(input, thirdPartyDecryptedObject.asUtf8String());

        EncryptedGetObjectRequest request = new EncryptedGetObjectRequest(
                BUCKET,
                objectKey
        )
                .withInstructionFileSuffix("third-party-access-instruction-file");

        try {
            String v1ThirdPartyDecryptObject = IOUtils.toString(
                    v1ThirdPartyRotatedClient.getObject(request).getObjectContent(),
                    StandardCharsets.UTF_8
            );
            throw new RuntimeException(
                    "V1 client with EncryptionOnly cannot decrypt content after V3 re-encryption due to RSA algorithm upgrade"
            );
        } catch (SecurityException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "The content encryption algorithm used at encryption time does not match the algorithm stored for decryption time. The object may be altered or corrupted."
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testReEncryptInstructionFileUpgradesV1RsaEncryptionOnlyToV3()
            throws IOException {
        final String input =
                "Testing re-encryption of instruction file, upgrading legacy V1 Encryption Only RSA to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-encryption-only-to-v3-re-encrypt-instruction-file-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        EncryptionMaterialsProvider newMaterialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR_TWO)
                                .addDescription("rotated", "yes")
                                .addDescription("isLegacy", "no")
                );

        CryptoConfiguration newCryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1RotatedClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(newCryptoConfig)
                .withEncryptionMaterials(newMaterialsProvider)
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .build();

        ReEncryptInstructionFileResponse response =
                v3OriginalClient.reEncryptInstructionFile(
                        reEncryptInstructionFileRequest
                );

        ResponseBytes<GetObjectResponse> v3DecryptObject =
                v3RotatedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey).build()
                );

        assertEquals(input, v3DecryptObject.asUtf8String());

        try {
            String v1DecryptObject = v1RotatedClient.getObjectAsString(
                    BUCKET,
                    objectKey
            );
            throw new RuntimeException(
                    "V1 client with EncryptionOnly cannot decrypt content after V3 re-encryption due to RSA algorithm upgrade"
            );
        } catch (SecurityException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "The content encryption algorithm used at encryption time does not match the algorithm stored for decryption time. The object may be altered or corrupted."
                            )
            );
        }

        ResponseBytes<GetObjectResponse> instructionFile =
                wrappedClient.getObjectAsBytes(builder ->
                        builder.bucket(BUCKET).key(objectKey + ".instruction").build()
                );

        JsonNodeParser parser = JsonNodeParser.create();
        JsonNode instructionFileNode = parser.parse(instructionFile.asUtf8String());
        String wrappingAlgorithm = instructionFileNode
                .asObject()
                .get("x-amz-wrap-alg")
                .asString();
        assertEquals("RSA-OAEP-SHA1", wrappingAlgorithm);

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileEnforceRotation() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-enforce-rotation-test"
        );
        final String input =
                "Testing re-encryption of instruction file with AES Keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileEnforceRotationWithSameKey() {
        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "aes-re-encrypt-instruction-file-enforce-rotation-with-same-key-test"
        );
        final String input =
                "Testing re-encryption of instruction file with AES keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileEnforceRotation() {
        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring oldKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-enforce-rotation-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileEnforceRotationWithSameKey() {
        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring oldKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-enforce-rotation-with-same-key-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixEnforceRotation() {
        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-enforce-rotation-with-custom-suffix-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .enforceRotation(true)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixEnforceRotationWithSameKey() {
        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient client = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        final String objectKey = appendTestSuffix(
                "rsa-re-encrypt-instruction-file-enforce-rotation-with-custom-suffix-and-same-key-test"
        );
        final String input =
                "Testing re-encryption of instruction file with RSA Keyring and enforce rotation enabled";

        client.putObject(
                builder -> builder.bucket(BUCKET).key(objectKey).build(),
                RequestBody.fromString(input)
        );

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .enforceRotation(true)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    client.reEncryptInstructionFile(reEncryptInstructionFileRequest);
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, client);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV1ToV3UpgradeEnforceRotation() {
        final String objectKey = appendTestSuffix(
                "v1-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V1 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV1ToV3UpgradeEnforceRotationWithSameKey() {
        final String objectKey = appendTestSuffix(
                "v1-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-same-key-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V1 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV2ToV3EnforceRotationWithSameKey() {
        final String objectKey = appendTestSuffix(
                "v2-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-same-key-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V2 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY).addDescription("rotated", "no")
                );

        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV2ToV3EnforceRotation() {
        final String objectKey = appendTestSuffix(
                "v2-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V2 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY).addDescription("rotated", "no")
                );

        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV2ToV3EnforceRotation() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV2ToV3EnforceRotationWithSameKey() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-same-key-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV2ToV3EnforceRotation() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR).addDescription("rotated", "no")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV2ToV3EnforceRotationWithSameKey() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V2 to V3";
        final String objectKey = appendTestSuffix(
                "v2-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-same-key-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR).addDescription("rotated", "no")
                );
        CryptoConfigurationV2 cryptoConfig = new CryptoConfigurationV2(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3EncryptionV2 v2OriginalClient = AmazonS3EncryptionClientV2
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterialsProvider(materialsProvider)
                .build();

        v2OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "no").build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .materialsDescription(
                        MaterialsDescription.builder().put("rotated", "yes").build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV1ToV3EnforceRotation() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV1ToV3EnforceRotationWithSameKey() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-same-key-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV1ToV3EnforceRotation() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.AuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV1ToV3EnforceRotationWithSameKey() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-same-key-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.StrictAuthenticatedEncryption
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV1ToV3EnforceRotationEncryptionOnly() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-encryption-only-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey thirdPartyPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey thirdPartyPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair thirdPartyPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(thirdPartyPublicKey)
                .privateKey(thirdPartyPrivateKey)
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(thirdPartyPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileWithCustomSuffixV1ToV3EnforceRotationWithSameKeyEncryptionOnly() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-with-custom-suffix-enforce-rotation-same-key-encryption-only-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("isOwner", "yes")
                                .addDescription("access-level", "admin")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey clientPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey clientPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair clientPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(clientPublicKey)
                .privateKey(clientPrivateKey)
                .build();

        RsaKeyring clientKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "yes")
                                .put("access-level", "admin")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(clientKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring thirdPartyKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(clientPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("isOwner", "no")
                                .put("access-level", "user")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(thirdPartyKeyring)
                        .instructionFileSuffix("third-party-access-instruction-file")
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV1ToV3EnforceRotationEncryptionOnly() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-encryption-only-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        PublicKey newPublicKey = RSA_KEY_PAIR_TWO.getPublic();
        PrivateKey newPrivateKey = RSA_KEY_PAIR_TWO.getPrivate();

        PartialRsaKeyPair newPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(newPublicKey)
                .privateKey(newPrivateKey)
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(newPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testRsaKeyringReEncryptInstructionFileV1ToV3EnforceRotationWithSameKeyEncryptionOnly() {
        final String input =
                "Testing re-encryption of instruction file with RSA keyrings from V1 to V3";
        final String objectKey = appendTestSuffix(
                "v1-rsa-to-v3-re-encrypt-instruction-file-enforce-rotation-same-key-encryption-only-test"
        );

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(RSA_KEY_PAIR)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );
        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1OriginalClient = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1OriginalClient.putObject(BUCKET, objectKey, input);

        PublicKey originalPublicKey = RSA_KEY_PAIR.getPublic();
        PrivateKey originalPrivateKey = RSA_KEY_PAIR.getPrivate();

        PartialRsaKeyPair originalPartialRsaKeyPair = PartialRsaKeyPair
                .builder()
                .publicKey(originalPublicKey)
                .privateKey(originalPrivateKey)
                .build();

        RsaKeyring originalKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(originalKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyWrappingAlgorithms(true)
                .enableLegacyUnauthenticatedModes(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        RsaKeyring newKeyring = RsaKeyring
                .builder()
                .wrappingKeyPair(originalPartialRsaKeyPair)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3OriginalClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV1ToV3UpgradeEnforceRotationEncryptionOnly() {
        final String objectKey = appendTestSuffix(
                "v1-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-encryption-only-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V1 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY_TWO)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            assertTrue(response.enforceRotation());
        } catch (S3EncryptionClientException e) {
            fail("Enforce rotation should not throw exception");
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }

    @RetryingTest(3)
    public void testAesKeyringReEncryptInstructionFileV1ToV3UpgradeEnforceRotationWithSameKeyEncryptionOnly() {
        final String objectKey = appendTestSuffix(
                "v1-aes-to-v3-re-encrypt-instruction-file-with-enforce-rotation-same-key-encryption-only-test"
        );
        final String input =
                "Testing re-encryption of instruction file from V1 to V3 with AES Keyring and enforce rotation enabled";

        EncryptionMaterialsProvider materialsProvider =
                new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(AES_KEY)
                                .addDescription("rotated", "no")
                                .addDescription("isLegacy", "yes")
                );

        CryptoConfiguration cryptoConfig = new CryptoConfiguration(
                CryptoMode.EncryptionOnly
        )
                .withStorageMode(CryptoStorageMode.InstructionFile);

        AmazonS3Encryption v1Client = AmazonS3EncryptionClient
                .encryptionBuilder()
                .withCryptoConfiguration(cryptoConfig)
                .withEncryptionMaterials(materialsProvider)
                .build();

        v1Client.putObject(BUCKET, objectKey, input);

        AesKeyring oldKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .enableLegacyWrappingAlgorithms(true)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "no")
                                .put("isLegacy", "yes")
                                .build()
                )
                .build();

        S3Client wrappedClient = S3Client.create();
        S3EncryptionClient v3OriginalClient = S3EncryptionClient
                .builderV4()
                .keyring(oldKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .enableLegacyUnauthenticatedModes(true)
                .enableLegacyWrappingAlgorithms(true)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        AesKeyring newKeyring = AesKeyring
                .builder()
                .wrappingKey(AES_KEY)
                .materialsDescription(
                        MaterialsDescription
                                .builder()
                                .put("rotated", "yes")
                                .put("isLegacy", "no")
                                .build()
                )
                .build();

        S3EncryptionClient v3RotatedClient = S3EncryptionClient
                .builderV4()
                .keyring(newKeyring)
                .encryptionAlgorithm(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .commitmentPolicy(CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT)
                .instructionFileConfig(
                        InstructionFileConfig
                                .builder()
                                .instructionFileClient(wrappedClient)
                                .enableInstructionFilePutObject(true)
                                .build()
                )
                .build();

        ReEncryptInstructionFileRequest reEncryptInstructionFileRequest =
                ReEncryptInstructionFileRequest
                        .builder()
                        .bucket(BUCKET)
                        .key(objectKey)
                        .newKeyring(newKeyring)
                        .enforceRotation(true)
                        .build();

        try {
            ReEncryptInstructionFileResponse response =
                    v3OriginalClient.reEncryptInstructionFile(
                            reEncryptInstructionFileRequest
                    );
            fail("Enforce rotation should throw exception");
        } catch (S3EncryptionClientException e) {
            assertTrue(
                    e
                            .getMessage()
                            .contains(
                                    "Re-encryption failed due to enforced rotation! Old keyring is still able to decrypt the newly encrypted data key"
                            )
            );
        }

        deleteObject(BUCKET, objectKey, v3RotatedClient);
    }
}
