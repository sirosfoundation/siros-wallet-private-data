.PHONY: test test-client test-server test-fuzz build-client changeset prerelease-enter prerelease-exit version tag format

test: test-client test-server

test-client:
	$(MAKE) -C client test

test-server:
	$(MAKE) -C server test

test-server-fuzz:
	$(MAKE) -C server test-fuzz

build-client:
	$(MAKE) -C client build

format:
	$(MAKE) -C client format
	$(MAKE) -C server format

changeset:
	pnpm exec changeset add

# make prerelease-enter PRE=beta (or rc, alpha, ...)
prerelease-enter:
	pnpm exec changeset pre enter $(PRE)

prerelease-exit:
	pnpm exec changeset pre exit

version:
	pnpm exec dotenv -e .changeset/.env -- changeset version
	bash utils/version_crates.sh

tag:
	bash utils/tag.sh
