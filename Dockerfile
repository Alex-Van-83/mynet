FROM python:3.12-alpine

RUN apk add --no-cache \
    bash \
    ca-certificates \
    curl \
    docker-cli \
    iproute2 \
    tzdata

WORKDIR /opt/mynet

ENV PYTHONUNBUFFERED=1 \
    MYNET_ROOT=/opt/mynet \
    UI_HOST=0.0.0.0 \
    UI_PORT=8080 \
    SELF_CONTAINER_NAME=mynet-ui

EXPOSE 8080
EXPOSE 5353/udp
EXPOSE 5353/tcp

CMD ["python3", "-m", "webui.app"]
