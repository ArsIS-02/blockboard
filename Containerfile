FROM docker.io/library/python:3.13-alpine
RUN apk add --no-cache openssh-client sshpass \
    && pip install --no-cache-dir pexpect==4.9.0
WORKDIR /app
COPY app.py keenetic_cli.py index.html login.html blockboard.svg ./
ENV BB_PORT=8098 BB_DB=/data/blockboard.db
VOLUME /data
EXPOSE 8098
CMD ["python3", "app.py"]
