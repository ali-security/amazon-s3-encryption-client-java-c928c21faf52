// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.internal;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import software.amazon.encryption.s3.S3EncryptionClientException;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;
import software.amazon.encryption.s3.materials.EncryptionMaterials;

public class StreamingAesGcmContentStrategyTest {

    @Test
    public void buildStreamingAesGcmContentStrategyWithNullSecureRandomFails() {
      assertThrows(S3EncryptionClientException.class, () -> StreamingAesGcmContentStrategy.builder().secureRandom(null));
    }


    @Test
    public void testEncryptContentWithCommittingAlgorithm() throws Exception {
        javax.crypto.KeyGenerator keyGen = javax.crypto.KeyGenerator.getInstance("AES");
        keyGen.init(256);
        StreamingAesGcmContentStrategy strategy = StreamingAesGcmContentStrategy.builder().build();
        EncryptionMaterials materials = EncryptionMaterials.builder()
                .algorithmSuite(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .plaintextDataKey(keyGen.generateKey().getEncoded())
                .plaintextLength(100L)
                .build();

        org.junit.jupiter.api.Assertions.assertNull(materials.iv());
        org.junit.jupiter.api.Assertions.assertNull(materials.messageId());

        EncryptedContent encryptContent = strategy.encryptContent(materials, software.amazon.awssdk.core.async.AsyncRequestBody.fromString("test"));
        org.junit.jupiter.api.Assertions.assertNotNull(encryptContent.iv());
        org.junit.jupiter.api.Assertions.assertNotNull(encryptContent.messageId());
        org.junit.jupiter.api.Assertions.assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.iVLengthBytes(), encryptContent.iv().length);
        org.junit.jupiter.api.Assertions.assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.commitmentNonceLengthBytes(), encryptContent.messageId().length);
        // The key commitment is set on the encryption materials so it can be stored in the content metadata
        org.junit.jupiter.api.Assertions.assertNotNull(materials.getKeyCommitment());
        org.junit.jupiter.api.Assertions.assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.commitmentLengthBytes(), materials.getKeyCommitment().length);
        byte[] iv = new byte[12];
        java.util.Arrays.fill(iv, (byte) 0x01);
        org.junit.jupiter.api.Assertions.assertTrue(java.security.MessageDigest.isEqual(iv, encryptContent.iv()));
        javax.crypto.Cipher cipher = materials.getCipher(materials.iv());
        org.junit.jupiter.api.Assertions.assertTrue(java.security.MessageDigest.isEqual(iv, cipher.getIV()));
    }
}
