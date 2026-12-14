FROM python:3.12-alpine

RUN apk add --no-cache docker-cli

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY mynet/ /app/mynet/
COPY webui/ /app/webui/

RUN mkdir -p /app/configs /app/data

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('WEBUI_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3)"

CMD ["python", "-m", "mynet"]
