# syntax=docker/dockerfile:1
# nono-approver as a shared service: one Unix socket per client
# (NONO_APPROVER_SOCKETS, e.g. under /run/xe-approver/<client>/) and the
# approval page for a trusted router. Configure through NONO_APPROVER_* (README).
FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    NONO_APPROVER_STATE_DIR=/var/lib/nono-approver \
    NONO_APPROVER_SOCKET=off \
    NONO_APPROVER_NOTIFY=off

WORKDIR /opt/nono-approver
COPY package.json server.mjs index.html ./
RUN set -eux; \
    node --check server.mjs; \
    install -d -o node -g node -m 0700 /var/lib/nono-approver; \
    install -d -o node -g node -m 0755 /run/xe-approver

USER node
VOLUME ["/var/lib/nono-approver"]
EXPOSE 7377
ENTRYPOINT ["node", "/opt/nono-approver/server.mjs"]
