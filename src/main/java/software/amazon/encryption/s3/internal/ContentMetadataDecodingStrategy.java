// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.internal;

import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;

import java.util.Map;

@FunctionalInterface
public interface ContentMetadataDecodingStrategy {
    ContentMetadata decodeMetadata(GetObjectRequest request, GetObjectResponse response);

    /**
     * Determines if V1/V2 format is present in object metadata.
     * All V1/V2 keys must be present in object metadata.
     */
    static boolean isV1V2InObjectMetadata(Map<String, String> objectMetadata) {
        return objectMetadata.containsKey(MetadataKeyConstants.CONTENT_IV)
                && (objectMetadata.containsKey(MetadataKeyConstants.ENCRYPTED_DATA_KEY_V1)
                || objectMetadata.containsKey(MetadataKeyConstants.ENCRYPTED_DATA_KEY_V2));
    }

    /**
     * Determines if V3 format is present in object metadata.
     * "x-amz-c" and "x-amz-d" and "x-amz-i" keys are always in object metadata, and "x-amz-3" is also in object metadata.
     */
    static boolean isV3InObjectMetadata(Map<String, String> objectMetadata) {
        return objectMetadata.containsKey(MetadataKeyConstants.ENCRYPTED_DATA_KEY_V3)
                && objectMetadata.containsKey(MetadataKeyConstants.KEY_COMMITMENT_V3)
                && objectMetadata.containsKey(MetadataKeyConstants.MESSAGE_ID_V3)
                && objectMetadata.containsKey(MetadataKeyConstants.CONTENT_CIPHER_V3);
    }

    /**
     * Determines if V3 format uses instruction file.
     * "x-amz-c" and "x-amz-d" and "x-amz-i" are in object metadata, but "x-amz-3" is not present (must be in instruction file).
     */
    static boolean isV3InInstructionFile(Map<String, String> objectMetadata) {
        //= specification/s3-encryption/data-format/content-metadata.md#determining-s3ec-object-status
        //# - If the metadata contains "x-amz-3" and "x-amz-d" and "x-amz-i" then the object MUST be considered an S3EC-encrypted object using the V3 format.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //# In the V3 message format, some of the content metadata MUST be stored in the Instruction File while
        //# the rest of the content metadata MUST be stored in the Object Metadata.
        return objectMetadata.containsKey(MetadataKeyConstants.CONTENT_CIPHER_V3)
                && objectMetadata.containsKey(MetadataKeyConstants.KEY_COMMITMENT_V3)
                && objectMetadata.containsKey(MetadataKeyConstants.MESSAGE_ID_V3)
                && !objectMetadata.containsKey(MetadataKeyConstants.ENCRYPTED_DATA_KEY_V3);
    }
}
