# w4f — passive TLS/CDN/WAF fingerprinting, containerised.
#
#   docker build -t w4f .
#   docker run --rm w4f --target example.com
#   docker run --rm w4f --list-signatures
#
# Ships with the optional deps (cryptography + dnspython) so the container has
# the complete signal set. Runs as a non-root user: the tool only makes outbound
# DNS/TLS/HTTP, so it needs no privileges.
FROM python:3.12-slim AS build
WORKDIR /src
# Copy only what the build needs first, for layer caching.
COPY pyproject.toml README.md LICENSE ./
COPY w4f ./w4f
# Build a wheel with the full extra into a venv we can copy to a clean stage.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir ".[full]"

FROM python:3.12-slim
# Non-root: a scanner should not run as root.
RUN useradd --create-home --uid 10001 w4f
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
USER w4f
WORKDIR /home/w4f
ENTRYPOINT ["w4f"]
CMD ["--help"]
