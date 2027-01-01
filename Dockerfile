# SPDX-License-Identifier: AGPL-3.0-only
# Ảnh chạy: distroless (không shell) + docker CLI tĩnh để tạo container quét.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /server ./cmd/server

FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker

FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
COPY --from=build /server /app/server
COPY --from=web /web/dist /app/web
COPY plugins /app/plugins
COPY LICENSE THIRD_PARTY_NOTICES.md /app/
WORKDIR /app
ENV HOME=/tmp CREWDUVA_WEB=/app/web CREWDUVA_PLUGINS=/app/plugins CREWDUVA_ADDR=0.0.0.0:4200
EXPOSE 4200
ENTRYPOINT ["/app/server"]
