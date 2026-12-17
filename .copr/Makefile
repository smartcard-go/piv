NAME := piv
SPEC := $(dir $(lastword $(MAKEFILE_LIST)))$(NAME).spec
outdir ?= $(CURDIR)

.PHONY: srpm

srpm:
	@set -eu; \
	if [ "$$(id -u)" -eq 0 ] && command -v dnf >/dev/null 2>&1; then \
		dnf -y --setopt=install_weak_deps=False install git-core golang rpm-build; \
	fi; \
	if exact=$$(git describe --tags --exact-match --match 'v*' 2>/dev/null); then \
		version="$${exact#v}"; \
		release="1"; \
	elif desc=$$(git describe --tags --long --match 'v*' 2>/dev/null); then \
		sha="$${desc##*-g}"; \
		rest="$${desc%-g*}"; \
		count="$${rest##*-}"; \
		tag="$${rest%-*}"; \
		version="$${tag#v}"; \
		release="1.$${count}.git$${sha}"; \
	else \
		version="0.0.0"; \
		release="0.git$$(git rev-parse --short HEAD)"; \
	fi; \
	version=$$(printf '%s' "$$version" | tr '-' '~'); \
	date=$$(LC_ALL=C git log -1 --format=%cd --date=format:'%a %b %d %Y'); \
	stage=$$(mktemp -d); \
	trap 'rm -rf "$$stage"' EXIT; \
	mkdir -p "$$stage/SOURCES" "$$stage/SPECS" "$(outdir)"; \
	git archive --format=tar --prefix="$(NAME)-$$version/" HEAD | tar -xf - -C "$$stage"; \
	(cd "$$stage/$(NAME)-$$version" && GOTOOLCHAIN=auto go mod vendor); \
	tar -C "$$stage" -czf "$$stage/SOURCES/$(NAME)-$$version.tar.gz" "$(NAME)-$$version"; \
	sed \
		-e "s/@VERSION@/$$version/g" \
		-e "s/@RELEASE@/$$release/g" \
		-e "s/@DATE@/$$date/g" \
		"$(SPEC)" > "$$stage/SPECS/$(NAME).spec"; \
	rpmbuild -bs \
		--define "_topdir $$stage" \
		--define "_srcrpmdir $(abspath $(outdir))" \
		"$$stage/SPECS/$(NAME).spec"
