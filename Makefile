.PHONY: dev dev-tunnel odoo-image dev-down dev-reset dev-logs dev-e2e check test test-postgres build topology-secret-check topology-odoo-isolation-check configure compose-config
export CARGO_TARGET_DIR ?= /tmp/mb-control-target
# make dev runs the local stack. TUNNEL=1 publishes it at PUBLIC_DOMAIN through
# Cloudflare Tunnel (dev1.makersbrain.net); BACKUP=1 adds nightly S3 backups.
DEV_FILES = -f deploy/compose.yml -f deploy/compose.dev.yml \
  $(if $(TUNNEL),-f deploy/compose.cloudflare.yml) $(if $(BACKUP),-f deploy/compose.backup.yml)
DEV_COMPOSE = docker compose --project-name mb-dev --env-file deploy/.env $(DEV_FILES)
ODOO_ADDONS ?= ../mb-odoo-addons

check:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
	python3 tools/validate_contract.py
	python3 tools/test_validate_contract.py
	python3 tools/test_compose_secret_canary.py
	python3 tools/test_local_secret_bootstrap.py
	python3 tools/test_topology_odoo_isolation.py --self-test
	npm --prefix web run check

test:
	cargo test --workspace --all-features --locked --no-fail-fast
	cargo test --doc --workspace --locked

# Needs CONTROL_TEST_DATABASE_URL and CONTROL_TEST_ADMIN_URL (see tools/verify-postgres-suites.sh).
test-postgres:
	./tools/verify-postgres-suites.sh

topology-secret-check:
	./tools/test_docker_secret_subpath.sh

topology-odoo-isolation-check:
	python3 tools/test_topology_odoo_isolation.py

build:
	cargo build --locked --release
	npm --prefix web run build

compose-config:
	docker compose --env-file deploy/.env.example -f deploy/compose.yml config --quiet

configure:
	./deploy/generate-local-config.sh

# The release image workshops run in development, built from mb-odoo-addons.
odoo-image:
	docker build --file $(ODOO_ADDONS)/deploy/Odoo.Dockerfile --tag mb-odoo:dev $(ODOO_ADDONS)

dev: configure odoo-image
	$(if $(TUNNEL),./deploy/install-tunnel-token.sh)
	$(DEV_COMPOSE) up -d --build

dev-tunnel:
	$(MAKE) dev TUNNEL=1

dev-down:
	$(DEV_COMPOSE) down --remove-orphans

dev-reset:
	$(DEV_COMPOSE) down -v --remove-orphans

dev-logs:
	$(DEV_COMPOSE) logs -f

dev-e2e:
	npm --prefix tools/dev-e2e ci --silent
	node tools/dev-e2e/create-workshop.mjs $(SLUG)
