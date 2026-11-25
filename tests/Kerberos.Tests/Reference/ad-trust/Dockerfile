FROM ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        samba-ad-dc samba-ad-provision krb5-user dnsutils libicu74 libunwind8 \
    && rm -rf /var/lib/apt/lists/*
