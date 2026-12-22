# This version number must be kept in sync with CI workflow lint one.
ARG IMAGE=golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93
FROM ${IMAGE}

# The timeout specified below is used by 'make lint'. Please keep in sync with
# the timeout specified in .golangci.yml used by the CI.
ENTRYPOINT ["golangci-lint", "run", "--fix", "--timeout=10m0s"]
