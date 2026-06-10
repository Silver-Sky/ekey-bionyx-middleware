FROM python:3.12-alpine

# openssl is only needed when TLS_ENABLED=true (self-signed cert generation)
RUN apk add --no-cache openssl

WORKDIR /app
COPY pyproject.toml README.md LICENSE loxbridge.py ./
RUN pip install --no-cache-dir .

# Drop privileges; /app stays writable for auto-generated TLS certs
RUN adduser -D -H loxbridge && chown loxbridge /app
USER loxbridge

EXPOSE 8081
CMD ["loxbridge"]
