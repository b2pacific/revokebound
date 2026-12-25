FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/ ./cmd/...

FROM build AS build-llm
WORKDIR /src/examples/llm-agent
RUN go mod download && CGO_ENABLED=0 go build -trimpath -o /out-llm/llm-agent .

FROM gcr.io/distroless/static-debian12:nonroot AS llm
COPY --from=build-llm /out-llm/ /

# The default image comes last and does not contain the LLM agent.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /
