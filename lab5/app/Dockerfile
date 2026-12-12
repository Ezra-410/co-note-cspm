# Co-note demo image (CYB 319 Lab 05) - HARDENED (Milestone 1 fix)
FROM python:3.12-slim
# Fix the 10 HIGH OS CVEs found by Trivy (openssl, zlib, ...) by applying
# Debian security updates, and remove pip/setuptools: the app needs no
# package manager at runtime (removes the 5 pip CVEs and an attacker tool).
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip setuptools wheel || true
WORKDIR /app
COPY app.py .
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin conote
USER 10001
EXPOSE 8080
CMD ["python", "/app/app.py"]
