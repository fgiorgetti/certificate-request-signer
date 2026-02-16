package main

import (
	"context"
	"log"

	"github.com/fgiorgetti/certificate-request-signer/internal/controller"
)

func main() {
	// Create client instance
	client, err := controller.NewClient()
	if err != nil {
		log.Fatal(err)
	}

	c := controller.NewController(client)
	ctx := context.Background()
	c.Start(ctx)

	<-ctx.Done()
}
