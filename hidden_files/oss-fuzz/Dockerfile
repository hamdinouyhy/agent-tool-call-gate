# OSS-Fuzz Dockerfile for agent-tool-call-gate (PREP ONLY, not submitted).
# Follows the OSS-Fuzz Python guide:
# https://google.github.io/oss-fuzz/getting-started/new-project-guide/python-lang/
# Base image already carries Atheris and the Python fuzzing toolchain.
FROM gcr.io/oss-fuzz-base/base-builder-python:ubuntu-24-04
RUN git clone --depth 1 https://github.com/waseem1302-x/agent-tool-call-gate.git
WORKDIR agent-tool-call-gate
COPY build.sh $SRC/
