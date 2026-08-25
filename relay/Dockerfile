FROM nginx:1.27-alpine

# The relay speaks TLS to api.telegram.org and verifies the certificate, so
# the CA bundle must exist. Installing it explicitly rather than relying on
# whatever the base image happens to ship keeps that from silently breaking
# on a base-image bump.
RUN apk add --no-cache ca-certificates && update-ca-certificates
