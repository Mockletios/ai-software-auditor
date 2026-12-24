# Image chứa toàn bộ công cụ quét. Mọi thứ tải về đều được ghim bằng digest, hash hoặc commit.
# Dùng bản đầy đủ vì có sẵn git (Gitleaks cần để đọc lịch sử), khỏi phải apt-get install không ghim.
ARG PYTHON_IMAGE=python:3.13-bookworm@sha256:13fd93ea124518ab0c504b2eabd13e11d22706a958c82c0091b0399f22c2f82f
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e

FROM ${NODE_IMAGE} AS eslint
WORKDIR /opt/eslint
COPY eslint/package.json eslint/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY eslint/eslint.config.js ./

FROM ${PYTHON_IMAGE} AS downloads
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=8.30.1
# Kho rule của Semgrep chỉ cho phép dùng nội bộ: https://semgrep.dev/legal/rules-license
ARG SEMGREP_RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
COPY fetch_tools.py /fetch_tools.py
RUN python -I /fetch_tools.py "${TARGETARCH:-amd64}" "${TRIVY_VERSION}" "${GITLEAKS_VERSION}" "${SEMGREP_RULES_COMMIT}"

FROM ${PYTHON_IMAGE}
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY --from=eslint /usr/local/bin/node /usr/local/bin/node
COPY --from=eslint /opt/eslint /opt/eslint
COPY --from=downloads /out/bin/ /usr/local/bin/
COPY --from=downloads /out/semgrep-rules /opt/semgrep-rules
RUN mkdir -p /trivy-cache && chown 65534:65534 /trivy-cache
USER 65534:65534
WORKDIR /tmp
