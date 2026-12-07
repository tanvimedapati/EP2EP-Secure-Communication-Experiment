PY ?= python3

.PHONY: test test-ondemand test-agent test-lifecycle package

test: test-ondemand test-agent test-lifecycle

test-ondemand:
	cd ondemand && $(PY) -m unittest test_guard test_directory test_connector test_flow test_updown

test-agent:
	cd agent2 && $(PY) -m unittest discover -p "test_*.py"

test-lifecycle:
	cd lifecycle && $(PY) -m unittest test_lifecycle

package:
	package/build.sh
