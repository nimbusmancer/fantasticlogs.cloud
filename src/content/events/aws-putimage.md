---
title: PutImage
description: "Registers an ECR image manifest and associated tag after layer upload."
tactics:
  - persistence
techniques:
  - T1525
csp: AWS
service: AWS - ECR
tags: ["AWS", "ECR"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates or updates ECR image-manifest and tag metadata. Layer blobs are uploaded separately (`InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`) or must already exist; `PutImage` is not the layer-upload operation. Tag mutability settings (`IMMUTABLE` vs. `MUTABLE`) can prevent overwriting an existing tag. Image digests identify manifest content independently of mutable tags.

### Security Context

An attacker could implant an internal container image (T1525), while ordinary CI/CD pushes routinely invoke this operation. Overwriting a `latest` tag does not force running workloads to update. Establish malicious content, an accepted tag/digest change, and consumer pull/deployment behavior before claiming compromise.

### Log Source

CloudTrail management event with `eventSource: ecr.amazonaws.com` and `eventName: PutImage`. Check `errorCode`, `errorMessage`, and resulting repository tag/digest state.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.registryId`, `requestParameters.repositoryName`, `requestParameters.imageTag` | Destination registry, repository, and requested tag. |
| `requestParameters.imageManifest` | Manifest descriptors; digests alone do not establish payload behavior. |
| `responseElements.image.imageId`, `resources` | Returned image digest/tag and repository ARN for correlation with workload pulls. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and CI/CD vs. interactive client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, ECR Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ImageTagAlreadyExistsException` or permission denials from successful pushes. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target repository, and timing with approved CI/CD build workflows.
2. Verify caller identity, build provenance, repository ownership, and tag mutability settings.
3. Compare old and new digests and inspect referenced layer contents, signatures, and vulnerability scan results.
4. Correlate image pulls (`BatchGetImage`) and ECS/EKS deployments to the exact digest; [GetAuthorizationToken](/events/aws-getauthorizationtoken/) alone does not prove an earlier stolen-token chain.

### Sample Event

**Synthetic scenario.** Draco registers a synthetic manifest under tag `latest` in `occamy-pipeline-base` using a long-term IAM user access key. Its placeholder layer digests and sizes do not represent a tested image or prove a backdoor; the response digest is computed from the illustrative manifest. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2026-04-16T00:02:48Z",
  "eventSource": "ecr.amazonaws.com",
  "eventName": "PutImage",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ecr.put-image",
  "requestParameters": {
    "repositoryName": "occamy-pipeline-base",
    "imageTag": "latest",
    "registryId": "555123456789",
    "imageManifest": "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\"config\":{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":5921,\"digest\":\"sha256:b6faab4869fdc78ac815fb2a7858f88138f2680c5fecd38de4721d5adf312319\"},\"layers\":[{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":43252507,\"digest\":\"sha256:f7e8bcd71231a171c5b3a394faa8b85b13380b2aab86ed5b65fdb1d6c2b5f028\"},{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":2147483,\"digest\":\"sha256:6ea371b2599069b867aa8ad5ac9ba990ca4b5a5098cad1c3400adc304f1da309\"}]}"
  },
  "responseElements": {
    "image": {
      "repositoryName": "occamy-pipeline-base",
      "registryId": "555123456789",
      "imageId": {
        "imageDigest": "sha256:b21f267715b02861b8dcbd95b832859b133e3534315e22a3eca58a60111fa872",
        "imageTag": "latest"
      },
      "imageManifest": "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\"config\":{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":5921,\"digest\":\"sha256:b6faab4869fdc78ac815fb2a7858f88138f2680c5fecd38de4721d5adf312319\"},\"layers\":[{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":43252507,\"digest\":\"sha256:f7e8bcd71231a171c5b3a394faa8b85b13380b2aab86ed5b65fdb1d6c2b5f028\"},{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":2147483,\"digest\":\"sha256:6ea371b2599069b867aa8ad5ac9ba990ca4b5a5098cad1c3400adc304f1da309\"}]}"
    }
  },
  "requestID": "90000000-0000-4000-8000-000101101110",
  "eventID": "90000000-0000-4000-8000-000101101111",
  "readOnly": false,
  "resources": [
    {
      "ARN": "arn:aws:ecr:us-east-1:555123456789:repository/occamy-pipeline-base",
      "accountId": "555123456789"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "api.ecr.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [PutImage API](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImage.html)
- [Image tag mutability in Amazon ECR](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html)
- [ECR CloudTrail logging](https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1525](https://attack.mitre.org/techniques/T1525/)
