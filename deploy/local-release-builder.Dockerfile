# Dedicated development-only build runner. The API image never receives Docker.
FROM ghcr.io/sigstore/cosign/cosign:v3.0.6@sha256:de9c65609e6bde17e6b48de485ee788407c9502fa08b8f4459f595b21f56cd00 AS cosign
FROM ghcr.io/oras-project/oras:v1.3.0@sha256:6ce045ce069a89934d6666b8b49f9c4c0145201bd6de6dbe2aee267814c55468 AS oras
FROM docker:28.3.3-cli@sha256:0135662b510037ea581d99c2e5929c5e01185139c0b86986a418bd4da0b98a44
RUN apk add --no-cache python3 py3-pip git \
 && python3 -m venv /opt/builder \
 && /opt/builder/bin/pip install --no-cache-dir 'psycopg[binary]==3.2.9'
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY --from=oras /bin/oras /usr/local/bin/oras
COPY tools/local_release_builder.py /opt/local_release_builder.py
ENV PATH="/opt/builder/bin:${PATH}" PYTHONUNBUFFERED=1 COSIGN_PASSWORD=""
ENTRYPOINT ["python3", "/opt/local_release_builder.py"]
