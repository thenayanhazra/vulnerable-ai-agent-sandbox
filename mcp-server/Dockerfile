FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 8091

HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8091/health', timeout=2)" || exit 1

CMD ["python3", "/app/server.py", "--transport", "http", "--host", "0.0.0.0", "--port", "8091"]
