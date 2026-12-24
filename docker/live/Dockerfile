# Image kiểm thử ứng dụng đang chạy. Đã có Chromium, thêm Schemathesis, Hypothesis và k6.
ARG PLAYWRIGHT_IMAGE=mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
ARG K6_IMAGE=grafana/k6@sha256:3d8e5c7f1d53ec59408c2ffbd9943602a0985ffcbd4a2430ec00f3ffca89796e

FROM ${K6_IMAGE} AS k6

FROM ${PLAYWRIGHT_IMAGE}
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --break-system-packages --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
COPY --from=k6 /usr/bin/k6 /usr/local/bin/k6
ENV PYTHONPATH=/kit PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
WORKDIR /tmp
