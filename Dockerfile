# Build stage
FROM golang:1.23-alpine AS builder

WORKDIR /app
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o suricata-triage .

# Runtime stage
FROM alpine:3.20

RUN apk --no-cache add ca-certificates tzdata

WORKDIR /app
COPY --from=builder /app/suricata-triage .

# Create non-root user
RUN adduser -D -g '' appuser
USER appuser

ENTRYPOINT ["./suricata-triage"]