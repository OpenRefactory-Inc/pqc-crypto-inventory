#!/usr/bin/env bash
# Step 6: read TLS policies, certificates and keys from AWS. Read-only.
#
# For each profile and region in config.env, this writes:
#   aws-lb-<profile>-<region>.json   load balancer listeners and their TLS policy
#   aws-acm-<profile>-<region>.json  ACM certificates and their key type
#   aws-kms-<profile>-<region>.json  KMS keys and their key spec
#   aws-ec2-keys-<profile>-<region>.json  EC2 SSH key pairs and their key type
#   aws-apigw-<profile>-<region>.json     API Gateway custom domains and their TLS policy
#   aws-rds-<profile>-<region>.json       RDS databases and the CA that signs their certificate
#   aws-pca-<profile>-<region>.json       AWS Private CA authorities and their key and signing algorithm
#   aws-cloudfront-<profile>.json          CloudFront distributions, their TLS setting and their origins, with
#                                          the protocol CloudFront uses to reach each origin (global)
#
# The IAM permissions needed: elasticloadbalancing:Describe*, acm:ListCertificates,
# kms:ListKeys, kms:DescribeKey, ec2:DescribeKeyPairs, apigateway:GET, rds:DescribeDBInstances,
# acm-pca:ListCertificateAuthorities and cloudfront:ListDistributions. The AWS managed
# SecurityAudit policy covers them. Anything you can't read is skipped with a warning.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
need aws "Install the AWS CLI."
need jq "Install jq."
OUT="$RESULTS_DIR/06-cloud"
mkdir -p "$OUT"

# By default ACM only lists RSA-2048 certificates, so ask for every key type.
ACM_KEY_TYPES="RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"

for profile in ${AWS_PROFILES:-}; do
  for region in ${AWS_REGIONS:-us-east-1}; do
    A=(aws --profile "$profile" --region "$region" --output json)
    tag="$(safe_name "$profile")-$region"
    log "AWS $profile $region"

    # Load balancer listeners
    listeners='[]'
    for lb in $("${A[@]}" elbv2 describe-load-balancers --query 'LoadBalancers[].[LoadBalancerArn]' \
                  --output text 2>/dev/null || true); do
      name="${lb#*loadbalancer/}"; name="${name#*/}"; name="${name%%/*}"
      got=$("${A[@]}" elbv2 describe-listeners --load-balancer-arn "$lb" 2>/dev/null \
              | jq --arg n "$name" '[.Listeners[] | {LoadBalancerName: $n, ListenerArn, Port, Protocol, SslPolicy}]') \
        || got='[]'
      listeners=$(jq -n --argjson a "$listeners" --argjson b "$got" '$a + $b')
    done
    jq -n --arg r "$region" --argjson l "$listeners" '{pqcinv: "aws-lb", region: $r, listeners: $l}' \
      > "$OUT/aws-lb-$tag.json"

    # ACM certificates
    "${A[@]}" acm list-certificates --includes "keyTypes=$ACM_KEY_TYPES" 2>/dev/null \
      | jq --arg r "$region" '{pqcinv: "aws-acm", region: $r,
            certificates: [.CertificateSummaryList[] | {CertificateArn, DomainName, KeyAlgorithm, NotAfter}]}' \
      > "$OUT/aws-acm-$tag.json" || warn "Could not list ACM certificates in $region"

    # KMS keys
    keys='[]'
    for id in $("${A[@]}" kms list-keys --query 'Keys[].[KeyId]' --output text 2>/dev/null || true); do
      k=$("${A[@]}" kms describe-key --key-id "$id" 2>/dev/null \
            | jq '.KeyMetadata | {KeyId, KeySpec, KeyUsage, KeyManager, KeyState}') || continue
      keys=$(jq -n --argjson a "$keys" --argjson b "$k" '$a + [$b]')
    done
    jq -n --arg r "$region" --argjson k "$keys" '{pqcinv: "aws-kms", region: $r, keys: $k}' \
      > "$OUT/aws-kms-$tag.json"

    # EC2 SSH key pairs
    "${A[@]}" ec2 describe-key-pairs 2>/dev/null \
      | jq --arg r "$region" '{pqcinv: "aws-ec2-keys", region: $r,
            keys: [.KeyPairs[] | {KeyName, KeyPairId, KeyType}]}' \
      > "$OUT/aws-ec2-keys-$tag.json" || warn "Could not list EC2 key pairs in $region"

    # API Gateway custom domains (REST APIs, then HTTP and WebSocket APIs)
    rest=$("${A[@]}" apigateway get-domain-names 2>/dev/null \
             | jq '[.items[]? | {DomainName: .domainName, SecurityPolicy: .securityPolicy}]') || rest='[]'
    http=$("${A[@]}" apigatewayv2 get-domain-names 2>/dev/null \
             | jq '[.Items[]? | {DomainName, SecurityPolicy: (.DomainNameConfigurations[0].SecurityPolicy)}]') \
      || http='[]'
    jq -n --arg r "$region" --argjson a "$rest" --argjson b "$http" \
      '{pqcinv: "aws-apigw", region: $r, domains: ($a + $b | unique_by(.DomainName))}' > "$OUT/aws-apigw-$tag.json"

    # RDS databases and their certificate authority
    "${A[@]}" rds describe-db-instances 2>/dev/null \
      | jq --arg r "$region" '{pqcinv: "aws-rds", region: $r,
            databases: [.DBInstances[] | {DBInstanceIdentifier, Engine, CACertificateIdentifier}]}' \
      > "$OUT/aws-rds-$tag.json" || warn "Could not list RDS databases in $region"

    # AWS Private CA
    "${A[@]}" acm-pca list-certificate-authorities 2>/dev/null \
      | jq --arg r "$region" '{pqcinv: "aws-pca", region: $r,
            authorities: [.CertificateAuthorities[] | {Arn, Type, Status, NotAfter,
              KeyAlgorithm: .CertificateAuthorityConfiguration.KeyAlgorithm,
              SigningAlgorithm: .CertificateAuthorityConfiguration.SigningAlgorithm,
              CommonName: .CertificateAuthorityConfiguration.Subject.CommonName}]}' \
      > "$OUT/aws-pca-$tag.json" || warn "Could not list Private CA authorities in $region"
  done

  # CloudFront is global: once per profile
  aws --profile "$profile" --output json cloudfront list-distributions 2>/dev/null \
    | jq '{pqcinv: "aws-cloudfront", region: "global",
          distributions: [.DistributionList.Items[]? | {Id, DomainName, Aliases: (.Aliases.Items // []),
            MinimumProtocolVersion: .ViewerCertificate.MinimumProtocolVersion,
            DefaultCertificate: (.ViewerCertificate.CloudFrontDefaultCertificate // false),
            ViewerProtocolPolicies: ([.DefaultCacheBehavior.ViewerProtocolPolicy,
              .CacheBehaviors.Items[]?.ViewerProtocolPolicy] | map(select(. != null))),
            Origins: [.Origins.Items[]? | {DomainName,
              S3: (.S3OriginConfig != null and .CustomOriginConfig == null),
              VPC: (.VpcOriginConfig != null),
              OriginProtocolPolicy: .CustomOriginConfig.OriginProtocolPolicy,
              OriginSslProtocols: (.CustomOriginConfig.OriginSslProtocols.Items // []),
              HTTPPort: .CustomOriginConfig.HTTPPort, HTTPSPort: .CustomOriginConfig.HTTPSPort}]}]}' \
    > "$OUT/aws-cloudfront-$(safe_name "$profile").json" || warn "Could not list CloudFront distributions"
done
log "Step 6 done. Results are in $OUT"
