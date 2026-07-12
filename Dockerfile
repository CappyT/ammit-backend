# CGO-free static build (modernc sqlite is pure Go) → distroless runtime.
#   docker build -t ammit-backend:local .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /ammit-backend ./cmd/ammit-backend

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ammit-backend /ammit-backend
# sqlite DB lives on a mounted volume (default DB_DSN=/data/ammit.db);
# with the nonroot user (65532) set fsGroup accordingly in k8s.
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/ammit-backend"]
