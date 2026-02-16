package controller

import (
	"github.com/fgiorgetti/certificate-request-signer/pkg/generated/client/clientset/versioned"
	"k8s.io/client-go/kubernetes"
	controllerruntime "sigs.k8s.io/controller-runtime"
)

type Client struct {
	Kube    kubernetes.Interface
	Skupper versioned.Interface
}

func NewClient() (*Client, error) {
	config := controllerruntime.GetConfigOrDie()
	kubeClient, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	skupperClient, err := versioned.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	return &Client{
		Kube:    kubeClient,
		Skupper: skupperClient,
	}, nil
}
