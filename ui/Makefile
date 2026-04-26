# keep a single shell for all make recipes
.ONESHELL:
export DOCKER_DEFAULT_PLATFORM := linux/amd64
SHELL := /bin/bash


VALID_DBS := local
DB ?= local

ifeq ($(filter $(DB),$(VALID_DBS)),)
$(error DB must be one of: $(VALID_DBS))
endif

COMPOSE_FILE = -f compose.yml -f compose.$(DB).yml
DOCKER_COMPOSE = docker compose $(COMPOSE_FILE) --env-file .env.dev
RDS_ENV_FILE := .docker/rds/.env.rds

DOCKER_BUILD_BASE = $(DOCKER_COMPOSE) --progress plain build

DOCKER_BUILD = set -euo pipefail; \
	$(DOCKER_BUILD_BASE)

POETRY := poetry

DJANGO_MANAGE := $(DOCKER_COMPOSE) exec web python ./manage.py

.PHONY: build rebuild down down-delete up-sync up-ping exec


# incremental build
build:
	$(DOCKER_BUILD)

# full rebuild
rebuild: down
	@$(DOCKER_BUILD) --no-cache

# bring containers down
down:
	@$(DOCKER_COMPOSE) down

# bring containers down
down-delete:
	@$(DOCKER_COMPOSE) down -v --remove-orphans

# up in -d "detach" mode
up:
	@$(DOCKER_COMPOSE) up -d

stop:
	@$(DOCKER_COMPOSE) stop web

migrate:
	@$(DJANGO_MANAGE) migrate --noinput

psql:
	@$(DOCKER_COMPOSE) exec \
		-e PGPASSWORD=$$POSTGRES_PASSWORD \
		db \
		psql -h localhost -p $$POSTGRES_PORT -U $$POSTGRES_USER -d $$POSTGRES_DB

vi:
	docker volume inspect affp_postgres_data

db-shell:
	@$(DOCKER_COMPOSE) exec -it db sh

shell:
	@$(DOCKER_COMPOSE) exec -it web sh

dshell:
	@$(DJANGO_MANAGE) shell

csu:
	@$(DJANGO_MANAGE) createsuperuser --noinput

create-cookie-user:
	$(DJANGO_MANAGE) create_cookie_user --email "$(EMAIL)" --display-name "$(DISPLAYNAME)"

create-oauth2-client:
	$(DJANGO_MANAGE) create_oauth2_client --name "$(NAME)" --redirect-uri "http://localhost:8001/oauth2/callback/"

create-oidc-client:
	$(DJANGO_MANAGE) create_oidc_client --name "$(NAME)" --redirect-uri "http://localhost:8001/oidc/callback/"
