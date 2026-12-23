// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.internal;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.encryption.s3.S3EncryptionClientException;
import software.amazon.encryption.s3.S3EncryptionClientSecurityException;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class ContentMetadataV3FormatTest {

    private final GetObjectRequest getObjectRequest = GetObjectRequest.builder().bucket("test-bucket").key("test-key").build();

    private Map<String, String> v3Metadata() {
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-t", "{\"kms_cmk_id\":\"test-key-id\"}");
        metadata.put("x-amz-w", "12");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");
        return metadata;
    }

    @Test
    public void testV3WithEncryptionContext() {
        GetObjectResponse response = GetObjectResponse.builder().metadata(v3Metadata()).build();
        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        assertEquals(MetadataKeyConstants.V3_ALG_KMS_CONTEXT, new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
        assertEquals("test-key-id", result.encryptedDataKeyContext().get("kms_cmk_id"));
        assertEquals("key-commitment-data", new String(result.keyCommitment(), StandardCharsets.UTF_8));
        assertEquals("test-message-id", new String(result.contentMessageId(), StandardCharsets.UTF_8));
    }

    @Test
    public void testRangedGetV3() {
        GetObjectResponse response = GetObjectResponse.builder().metadata(v3Metadata()).contentRange("bytes 0-1023/2048").build();
        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_CTR_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
    }

    @Test
    public void testMissingKeysV3() {
        Map<String, String> metadata = v3Metadata();
        metadata.put("x-amz-c", "999");
        metadata.remove("x-amz-w");
        GetObjectResponse response = GetObjectResponse.builder().metadata(metadata).build();
        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, response));
        assertTrue(exception.getMessage().contains("Content metadata is tampered, required metadata to decrypt the object are missing"));
    }

    @Test
    public void testExclusiveKeysCollision() {
        // A V2 object with an injected V3 encrypted data key must be rejected
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-iv", "dGVzdC1pdi0xMi1i");
        metadata.put("x-amz-key-v2", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-matdesc", "{}");
        metadata.put("x-amz-wrap-alg", "AES/GCM");
        metadata.put("x-amz-cek-alg", "AES/GCM/NoPadding");
        metadata.put("x-amz-tag-len", "128");
        metadata.put("x-amz-key", "dGaskjbdviqebfviVkLWtleS1kYXRh");
        GetObjectResponse response = GetObjectResponse.builder().metadata(metadata).build();
        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, response));
        assertTrue(exception.getMessage().contains("Content metadata is tampered, required metadata to decrypt the object are missing"));

        Map<String, String> v3Collision = v3Metadata();
        v3Collision.put("x-amz-key-v2", "ZW5jcnlwdGVkLWtleS1kYXRh");
        GetObjectResponse v3Response = GetObjectResponse.builder().metadata(v3Collision).build();
        assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, v3Response));
    }

    @Test
    public void testV3InstructionFileWithObjectMetadataExclusiveKeysIsRejected() {
        Map<String, String> objectMetadata = new HashMap<>();
        objectMetadata.put("x-amz-c", "115");
        objectMetadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        objectMetadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");
        assertTrue(ContentMetadataDecodingStrategy.isV3InInstructionFile(objectMetadata));

        // Attacker-controlled instruction file attempts to replace the key commitment
        Map<String, String> instructionFile = new HashMap<>();
        instructionFile.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        instructionFile.put("x-amz-w", "02");
        instructionFile.put("x-amz-d", "YXR0YWNrZXItY29tbWl0bWVudA==");
        GetObjectResponse response = GetObjectResponse.builder().metadata(objectMetadata).build();
        S3EncryptionClientSecurityException exception = assertThrows(S3EncryptionClientSecurityException.class,
                () -> ContentMetadataStrategy.readFromV3InstructionFile(instructionFile, objectMetadata, response));
        assertTrue(exception.getMessage().contains("Instruction file is tampered, instruction file contains object metadata exclusive mapkeys"));

        // A legitimate V3 instruction file is merged with the object metadata
        instructionFile.remove("x-amz-d");
        ContentMetadata result = ContentMetadataStrategy.readFromV3InstructionFile(instructionFile, objectMetadata, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        assertEquals("key-commitment-data", new String(result.keyCommitment(), StandardCharsets.UTF_8));
    }
}
