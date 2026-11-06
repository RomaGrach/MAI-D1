all:
	$(MAKE) -C security
	$(MAKE) -C assembly

test: all
	$(MAKE) -C security test
	$(MAKE) -C assembly test
	cd assembly && python3 tests/replay.py

net-test: all
	sudo bash security/tests/netns.sh
	sudo env PROFILE=bucket bash security/tests/netns.sh

.PHONY: all test net-test
