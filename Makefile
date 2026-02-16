IMAGE := quay.io/fgiorgetti/cert-signer:local

build:
	docker build -t $(IMAGE) ./ -f Dockerfile.controller

push:
	docker push $(IMAGE)
