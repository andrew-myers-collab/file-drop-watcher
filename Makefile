.PHONY: test demo samples

test:
	go vet ./...
	go test ./...

demo:
	sh tools/demo.sh

samples:
	python tools/gen_samples.py
