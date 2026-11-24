# Agent image for `authsec-cli run --sandbox openshell`: OpenShell's base
# image plus the coding agents authsec-cli knows how to launch there.
#
#   docker build -t authsec/openshell-agents:latest -f build/openshell/agents.Dockerfile build/openshell
#
# OpenShell runs the sandbox as an unprivileged user and matches network rules
# against the program that connects (or a parent); authsec-cli's rules cover
# every program in the sandbox, which runs only the agent.
FROM nvcr.io/nvidia/base/ubuntu:24.04

ARG NODE_MAJOR=22
ARG CODEX_VERSION=latest
ARG CLAUDE_CODE_VERSION=latest

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git ripgrep less \
 && curl -fsSL https://deb.nodesource.com/setup_${NODE_MAJOR}.x | bash - \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nodejs \
 && npm install -g --omit=dev "@openai/codex@${CODEX_VERSION}" "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force \
 && rm -rf /var/lib/apt/lists/*
