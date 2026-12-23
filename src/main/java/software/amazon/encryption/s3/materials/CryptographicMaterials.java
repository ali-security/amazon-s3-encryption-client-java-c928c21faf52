// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.materials;

import software.amazon.awssdk.services.s3.model.S3Request;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;
import software.amazon.encryption.s3.internal.CipherMode;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.Provider;
import java.util.Map;

public interface CryptographicMaterials {
    AlgorithmSuite algorithmSuite();

    S3Request s3Request();

    Map<String, String> encryptionContext();

    SecretKey dataKey();

    Provider cryptoProvider();

    CipherMode cipherMode();

    Cipher getCipher(byte[] iv);

    /**
     * Returns the key commitment associated with these materials, if any.
     * Only algorithm suites which support key commitment use a key commitment.
     * @return the key commitment, or null if not applicable
     */
    default byte[] getKeyCommitment() {
        return null;
    }

    /**
     * Returns the Message ID associated with these materials, if any.
     * Only algorithm suites which support key commitment use a Message ID.
     * @return the Message ID, or null if not applicable
     */
    default byte[] messageId() {
        return null;
    }

    /**
     * Returns the IV associated with these materials, if any.
     * @return the IV, or null if not set
     */
    default byte[] iv() {
        return null;
    }
}
