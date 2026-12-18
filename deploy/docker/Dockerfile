# Lootless runtime image. The app and the sandbox host share this image; roles are split by command and compose settings.
# The base image is pinned by digest, not tag (tags can be moved).
FROM node:24.24.0-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

WORKDIR /app
# Code is owned by root → the runtime user (node) can only read it. Prevents web shell installation and code tampering.
COPY --chown=root:root . /app
# Sandbox host socket directory (the shared volume inherits this ownership)
RUN mkdir -p /run/lootless && chown node:node /run/lootless

USER node
ENV NODE_ENV=production
