# RedAmon's Kali sandbox image (built by run.sh from RedAmon's own Dockerfile) with one change.
# Kali's nmap carries NET_ADMIN and NET_RAW file capabilities. The adapter gives the sandbox
# neither, so the kernel would refuse to start nmap at all ("Operation not permitted"). A plain
# copy drops the file capabilities; nmap then does unprivileged (connect) scans.
ARG BASE
FROM ${BASE}
RUN cp /usr/lib/nmap/nmap /usr/lib/nmap/nmap.plain \
    && mv /usr/lib/nmap/nmap.plain /usr/lib/nmap/nmap \
    && printf '#!/bin/sh\nexec /usr/lib/nmap/nmap --unprivileged "$@"\n' >/usr/bin/nmap
# Fails the build if nmap still needs a capability that the run does not have.
RUN --network=none nmap -p 1 127.0.0.1 >/dev/null
