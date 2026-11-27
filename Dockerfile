FROM python:3.12-slim AS builder

WORKDIR /src
COPY pyproject.toml README.md LICENSE CHANGELOG.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps -w /wheels .

FROM python:3.12-slim

ARG VERSION=0.2.0
LABEL org.opencontainers.image.title="raksa-iocscan" \
      org.opencontainers.image.description="Defensive Malware Defense & IoC Scanner (Layer 5)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --gid 10001 raksa \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /sbin/nologin raksa

COPY --from=builder /wheels /tmp/wheels
RUN pip install --no-cache-dir --no-deps /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

WORKDIR /workspace
USER 10001:10001

ENTRYPOINT ["raksa-iocscan"]
CMD ["--help"]
