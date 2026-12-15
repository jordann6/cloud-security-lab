# LZ mode targets. Standalone mode (terraform/) is unchanged.
SCENARIOS := $(sort $(wildcard lz/scenarios/*.sh))

.PHONY: lz-run lz-scenario verify-gone
lz-run:            ## run every scenario against sandbox, evidence to evidence/<run>/
	@export RUN_ID=$$(date -u +%Y%m%dT%H%M%SZ); for s in $(SCENARIOS); do echo "== $$s"; bash $$s; done
lz-scenario:       ## run one, e.g. make lz-scenario S=05-unencrypted-ebs
	@bash lz/scenarios/$(S).sh
verify-gone:       ## assert no lab resources remain in sandbox
	@bash lz/verify-gone.sh
