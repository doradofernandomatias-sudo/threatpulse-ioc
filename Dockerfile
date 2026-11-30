FROM python:3.12-slim AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim
ENV THREATPULSE_CACHE_DIR=/home/threatpulse/.cache/threatpulse
RUN groupadd --gid 10001 threatpulse \
    && useradd --uid 10001 --gid 10001 --create-home threatpulse \
    && install -d -o threatpulse -g threatpulse "$THREATPULSE_CACHE_DIR"
RUN --mount=type=bind,from=builder,source=/wheels,target=/wheels \
    python -m pip install --root-user-action=ignore --no-cache-dir --no-index --find-links=/wheels threatpulse-ioc
USER threatpulse
WORKDIR /home/threatpulse
VOLUME ["/home/threatpulse/.cache/threatpulse"]
ENTRYPOINT ["threatpulse"]
CMD ["--help"]
