FROM python:3.12-slim-trixie

# Syft + Grype (pinning exact versions is recommended; this installs the latest)
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates \
 && curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh  | sh -s -- -b /usr/local/bin \
 && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN useradd -m -u 10001 portal && mkdir /data && chown portal /data
USER portal
ENV DATA_DIR=/data HOME=/home/portal GRYPE_DB_CACHE_DIR=/data/grype-db XDG_CACHE_HOME=/data/cache
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
