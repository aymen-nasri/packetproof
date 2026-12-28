# PacketProof node: every non-router host in the lab runs this one image, and its role comes
# from the start script rendered for it. The base image is pinned by digest.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# Services: unbound (resolver), nsd (authoritative DNS), dnsmasq (the outside's DNS), haproxy,
# step-certificates and step-cli (lab CA and ACME client), prometheus, blackbox exporter and grafana,
# dropbear (SSH on every internal host). Tools for tests: curl, dig, openssl, nmap, nping,
# ncat, tcpdump, iputils ping (supports don't-fragment), python3 for the small servers in bin/.
RUN apk add --no-cache \
      unbound nsd dnsmasq haproxy step-certificates step-cli prometheus prometheus-blackbox-exporter grafana \
      dropbear curl bind-tools openssl nmap nmap-nping nmap-ncat tcpdump iputils-ping iproute2 python3

COPY bin/ /usr/local/bin/
RUN chmod 0755 /usr/local/bin/*.py
