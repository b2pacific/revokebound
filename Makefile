TEST_PG_NAME := revokebound-test-pg
TEST_PG_PORT := 55433
export TEST_DATABASE_URL ?= postgres://postgres@127.0.0.1:$(TEST_PG_PORT)/postgres?sslmode=disable

.PHONY: test test-db test-db-stop lint vuln

## Run all tests with the race detector against a disposable PostgreSQL.
test: test-db
	go test -race ./...

## Trust authentication is acceptable only because the port is bound to loopback
## and the server holds nothing but throwaway test databases.
test-db:
	@docker inspect $(TEST_PG_NAME) >/dev/null 2>&1 || docker run -d --rm --name $(TEST_PG_NAME) \
		-e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:$(TEST_PG_PORT):5432 \
		--tmpfs /var/lib/postgresql postgres:18-alpine -c fsync=off -c max_connections=300 >/dev/null
	@for i in $$(seq 60); do docker exec $(TEST_PG_NAME) pg_isready -q -h 127.0.0.1 && exit 0; sleep 0.5; done; \
		echo "PostgreSQL did not start"; exit 1

test-db-stop:
	-docker stop $(TEST_PG_NAME)

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

.PHONY: demo demo-injection demo-browser demo-audit demo-down

## Build and start everything, then play the scenario with a scripted user.
demo:
	docker compose up --build --detach --wait authserver notes
	docker compose run --rm demo

## The same, but you log in and decide in your own browser.
demo-browser:
	docker compose up --build --detach --wait authserver notes
	@echo "Password for alice: $$(docker compose run --rm demo password)"
	docker compose run --rm demo browser

## An agent that obeys instructions planted in a note, with and without write access.
demo-injection:
	docker compose up --build --detach --wait authserver notes
	docker compose run --rm demo injection

## Check the audit log and print its checkpoint.
demo-audit:
	docker compose exec authserver /authserver verify-audit

## Stop the demo and delete its data and generated secrets.
demo-down:
	docker compose --profile demo down --volumes
