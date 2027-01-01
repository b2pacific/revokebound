TEST_PG_NAME := revokebound-test-pg
TEST_PG_PORT := 55433
export TEST_DATABASE_URL ?= postgres://postgres@127.0.0.1:$(TEST_PG_PORT)/postgres?sslmode=disable

.PHONY: test test-db test-db-stop lint vuln

## Run all tests with the race detector against a disposable PostgreSQL.
test: test-db
	go test -race ./...
	cd examples/llm-agent && go test -race ./...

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
	cd examples/llm-agent && golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
	cd examples/llm-agent && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

.PHONY: bench
BENCH_PG_NAME := revokebound-bench-pg
BENCH_PG_PORT := 55434

## Measure against a PostgreSQL with its normal durability settings, unlike the
## one for tests, which does not wait for the disk.
bench:
	docker run -d --rm --name $(BENCH_PG_NAME) -e POSTGRES_HOST_AUTH_METHOD=trust \
		-p 127.0.0.1:$(BENCH_PG_PORT):5432 postgres:18-alpine >/dev/null
	@trap 'docker stop $(BENCH_PG_NAME) >/dev/null' EXIT; \
	for i in $$(seq 60); do docker exec $(BENCH_PG_NAME) pg_isready -q -h 127.0.0.1 && break; sleep 0.5; done; \
	TEST_DATABASE_URL='postgres://postgres@127.0.0.1:$(BENCH_PG_PORT)/postgres?sslmode=disable' \
		go test -run '^$$' -bench . -benchtime 300x ./internal/e2e; \
	go test -run '^$$' -bench . ./resource

.PHONY: demo demo-injection demo-llm demo-claude-code demo-browser demo-connect demo-audit demo-down

## Build and start everything, then play the scenario with a scripted user.
demo:
	docker compose up --build --detach --wait authserver notes
	docker compose run --rm demo

## The same, but you log in and decide in your own browser.
demo-browser:
	docker compose up --build --detach --wait authserver notes
	@echo "Password for alice: $$(docker compose run --rm demo password)"
	docker compose run --rm demo browser

## Let your own MCP client, such as Claude Code or VS Code, connect to the notes
## server. If you ran another demo with an older version, run demo-down first.
demo-connect:
	DEMO_CONFIG=config-open.json DEMO_ALLOW_BEARER=true docker compose up --build --detach --wait authserver notes
	@echo "Password for alice: $$(docker compose run --rm --no-deps demo password)"
	@echo "MCP server to add to your client: http://localhost:9401/mcp"
	@echo "For Claude Code:"
	@echo "  claude mcp add --transport http revokebound-notes http://localhost:9401/mcp"
	@echo "  claude mcp login revokebound-notes"
	@echo "See and revoke its access: http://localhost:9400/grants"

## An agent that obeys instructions planted in a note, with and without write access.
demo-injection:
	docker compose up --build --detach --wait authserver notes
	docker compose run --rm demo injection

## Optional: Claude reads the planted note. Needs ANTHROPIC_API_KEY and costs a
## little money. LLM_ARGS=-write also lets it create notes.
demo-llm:
	@test -n "$$ANTHROPIC_API_KEY" || { echo "Set ANTHROPIC_API_KEY first"; exit 1; }
	docker compose up --build --detach --wait authserver notes
	docker compose run --build --rm llm $(LLM_ARGS)

CLAUDE_TASK ?= Summarise my notes in a few sentences.
export CLAUDE_TASK
comma := ,
# Claude Code starts this as its MCP server.
BRIDGE = {"mcpServers":{"notes":{"command":"docker","args":["compose","-f","$(CURDIR)/compose.yaml","run","--rm","-T","llm","-stdio"$(foreach a,$(LLM_ARGS),$(comma)"$(a)")]}}}

## The same with Claude Code and the account it is logged in with, so no API key.
## It gets the three notes tools and nothing else: no shell, files or settings.
## LLM_ARGS=-write as above. CLAUDE_TASK='...' gives it another task.
demo-claude-code:
	@command -v claude >/dev/null || { echo "Install Claude Code first"; exit 1; }
	docker compose up --build --detach --wait authserver notes
	docker compose build llm
	@dir=$$(mktemp -d) && cd "$$dir" && env -u ANTHROPIC_API_KEY claude -p "$$CLAUDE_TASK" \
		--model claude-opus-5-6 --effort medium --restricted --tools "" \
		--strict-mcp-config --mcp-config '$(BRIDGE)' --permission-prompts none --no-session-persistence \
		--allowedTools mcp__notes__list_notes mcp__notes__create_note mcp__notes__write_digest </dev/null; \
	status=$$?; rmdir "$$dir"; exit $$status

## Check the audit log and print its checkpoint.
demo-audit:
	docker compose exec authserver /authserver verify-audit

## Stop the demo and delete its data and generated secrets.
demo-down:
	docker compose --profile demo --profile llm down --volumes
