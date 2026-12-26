FROM golang:1-alpine AS packager
RUN CGO_ENABLED=0 go install github.com/kenchan0130/intunewin/cmd/intunewin@v0.1.0

FROM python:3.13-slim
COPY --from=packager /go/bin/intunewin /usr/local/bin/intunewin
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY entrypoint.sh /entrypoint.sh
RUN useradd --system app && mkdir /data && chown app /data && chmod +x /entrypoint.sh
EXPOSE 8080
# One process: sign-in tokens and publish status are held in memory. Starts as root so
# entrypoint.sh can fix DATA_DIR's ownership on a fresh mount, then drops to 'app'.
ENTRYPOINT ["/entrypoint.sh"]
