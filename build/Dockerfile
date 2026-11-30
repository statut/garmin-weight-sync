# Renpho -> Garmin sync, Python version.
# Every dependency is pinned by version and SHA-256 in requirements.txt.

# ---------- audit stage: fail the build on any known vulnerability ----------
FROM python:3.13-slim AS audit
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install pip-audit==2.10.1 \
 && pip-audit --strict --require-hashes --disable-pip -r /tmp/requirements.txt \
 && touch /tmp/audit-passed

# ---------- runtime ----------
FROM python:3.13-slim
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

# Ties this stage to the audit: no audit pass, no image.
COPY --from=audit /tmp/audit-passed /opt/audit-passed

COPY requirements.txt /app/requirements.txt
RUN pip install --require-hashes --only-binary=:all: --no-deps -r /app/requirements.txt \
 && pip check

COPY rgs.py /app/rgs.py
RUN chmod 0644 /app/rgs.py \
 && python -I -c "import ast; ast.parse(open('/app/rgs.py').read())" \
 && printf '#!/bin/sh\nexec python -I -u /app/rgs.py "$@"\n' > /usr/local/bin/rgs \
 && chmod 0755 /usr/local/bin/rgs

# HOME points at the in-memory /tmp, since the root filesystem is read-only.
ENV HOME=/tmp
WORKDIR /app
# -I: ignore PYTHON* variables, user site-packages and the current directory.
ENTRYPOINT ["python", "-I", "-u", "/app/rgs.py"]
CMD ["loop"]
