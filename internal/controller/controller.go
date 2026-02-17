package controller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"time"

	"github.com/fgiorgetti/certificate-request-signer/pkg/apis/skupper/v2alpha1"
	"github.com/fgiorgetti/certificate-request-signer/pkg/generated/client/informers/externalversions"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

type Controller struct {
	client   *Client
	requests map[string]*v2alpha1.CertificateRequest
}

func NewController(client *Client) *Controller {
	c := &Controller{
		client:   client,
		requests: make(map[string]*v2alpha1.CertificateRequest),
	}
	return c
}

func (c *Controller) reconcile(key string) error {
	// NOTE: this implementation does not persist state
	//       if it is restarted, all existing certificaterequests will
	//       be considered as signed if they are ready
	namespace, name, _ := cache.SplitMetaNamespaceKey(key)
	crClient := c.client.Skupper.SkupperV2alpha1().CertificateRequests(namespace)
	request, err := crClient.Get(context.Background(), name, v1.GetOptions{})
	if err != nil {
		if errors.IsNotFound(err) {
			log.Println("CertificateRequest", key, "deleted")
			delete(c.requests, key)
			return nil
		}
		return err
	}
	sign := false
	if cachedRequest, ok := c.requests[key]; ok {
		cachedCsr, _ := base64.StdEncoding.DecodeString(cachedRequest.Spec.Request)
		requestCsr, _ := base64.StdEncoding.DecodeString(request.Spec.Request)
		if !bytes.Equal(cachedCsr, requestCsr) {
			log.Println("CertificateRequest", key, "CSR changed")
			sign = true
		}
		if cachedRequest.Spec.Issuer != request.Spec.Issuer {
			log.Println("CertificateRequest", key, "issuer changed")
			sign = true
		}
		if !cachedRequest.IsReady() {
			log.Println("CertificateRequest", key, "not ready")
			sign = true
		}
	} else {
		log.Println("CertificateRequest", key, "created")
		sign = true
	}
	if !sign {
		return nil
	}
	log.Println("CertificateRequest", key, "signing")
	err = c.sign(request)
	if err != nil {
		log.Println("CertificateRequest", key, "failed to sign", err)
		return nil
	}
	c.requests[key] = request
	return nil
}

func (c *Controller) run(ctx context.Context) {
	// Create informer
	factory := externalversions.NewSharedInformerFactory(c.client.Skupper, time.Second*10)
	informer := factory.Skupper().V2alpha1().CertificateRequests().Informer()

	// Setup a Workqueue to handle rate-limiting and retries
	queue := workqueue.NewTypedRateLimitingQueue[string](workqueue.DefaultTypedItemBasedRateLimiter[string]())

	// Add Event Handlers to the Informer
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			key, _ := cache.MetaNamespaceKeyFunc(obj)
			queue.Add(key)
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			key, _ := cache.MetaNamespaceKeyFunc(newObj)
			queue.Add(key)
		},
		DeleteFunc: func(obj interface{}) {
			key, _ := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
			queue.Add(key)
		},
	})
	if err != nil {
		panic(err)
	}

	stopCh := make(chan struct{})

	go func() {
		<-ctx.Done()
		close(stopCh)
	}()

	// Start the informer
	go factory.Start(stopCh)

	// Wait for cache to sync
	if !cache.WaitForCacheSync(stopCh, informer.HasSynced) {
		panic("Timed out waiting for caches to sync")
	}

	// Recover state
	requests, err := c.client.Skupper.SkupperV2alpha1().CertificateRequests("").List(context.Background(), v1.ListOptions{})
	if err != nil {
		panic(err)
	}
	for _, req := range requests.Items {
		c.requests[req.Key()] = &req
	}

	// Worker loop
	for {
		key, quit := queue.Get()
		if quit {
			return
		}

		err := c.reconcile(key)
		if err == nil {
			queue.Forget(key)
		} else {
			queue.AddRateLimited(key)
		}
		queue.Done(key)
	}
}

func (c *Controller) Start(ctx context.Context) {
	go c.run(ctx)
}

func (c *Controller) readCaSecret(namespace string, issuer string) (*corev1.Secret, error) {
	return c.client.Kube.CoreV1().Secrets(namespace).Get(context.Background(), issuer, v1.GetOptions{})
}

func (c *Controller) sign(request *v2alpha1.CertificateRequest) error {
	var intermediate bool
	var issuer = request.Spec.Issuer
	if len(request.Spec.Issuer) == 0 {
		intermediate = true
	}
	rootCaCert, _, err := c.getCACertAndKey(request.Namespace, "default-ca")
	if err != nil {
		return err
	}
	if intermediate {
		issuer = "default-ca"
	}
	caCert, caKey, err := c.getCACertAndKey(request.Namespace, issuer)
	if err != nil {
		return err
	}
	csrBytes, err := base64.StdEncoding.DecodeString(request.Spec.Request)
	if err != nil {
		return err
	}
	csr, err := DecodeCSR(csrBytes)
	if err != nil {
		return err
	}
	err = csr.CheckSignature()
	if err != nil {
		return err
	}
	cert := x509.Certificate{
		Signature:          caCert.Signature,
		SignatureAlgorithm: caCert.SignatureAlgorithm,
		PublicKeyAlgorithm: csr.PublicKeyAlgorithm,
		PublicKey:          csr.PublicKey,
		SerialNumber:       big.NewInt(2),
		Subject:            csr.Subject,
		Issuer:             caCert.Subject,
		DNSNames:           csr.DNSNames,
		NotBefore:          time.Now(),
		NotAfter:           time.Now().Add(24 * time.Hour * 365 * 5),
		Extensions:         csr.Extensions,
		ExtraExtensions:    csr.ExtraExtensions,
	}
	if !intermediate {
		cert.Issuer = caCert.Subject
	} else {
		cert.IsCA = true
		cert.BasicConstraintsValid = true
		cert.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	}
	signedCertDerBytes, err := x509.CreateCertificate(rand.Reader, &cert, caCert, csr.PublicKey, caKey)
	if err != nil {
		return err
	}
	// encode as pem/base64 and save to certificaterequest.status
	signedCertBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signedCertDerBytes})
	caCertBytes := pem.EncodeToMemory(pemBlockForCert(caCert))
	if !intermediate {
		// TODO: ideally we should build a chain, but this sample only handles a single intermediate CA
		caCertBytes = append(caCertBytes, pem.EncodeToMemory(pemBlockForCert(rootCaCert))...)
	}
	request.Status.Certificate = base64.StdEncoding.EncodeToString(signedCertBytes)
	request.Status.CaCertificate = base64.StdEncoding.EncodeToString(caCertBytes)
	request.SetReady(nil)
	client := c.client.Skupper.SkupperV2alpha1().CertificateRequests(request.Namespace)
	updatedRequest, err := client.UpdateStatus(context.Background(), request, v1.UpdateOptions{})
	if err != nil {
		return err
	}
	c.requests[updatedRequest.Key()] = updatedRequest
	return nil
}

func (c *Controller) getCACertAndKey(namespace, name string) (*x509.Certificate, *rsa.PrivateKey, error) {
	caSecret, err := c.readCaSecret(namespace, name)
	if err != nil {
		return nil, nil, err
	}
	caCertData, ok := caSecret.Data["tls.crt"]
	if !ok || len(caCertData) == 0 {
		return nil, nil, fmt.Errorf("invalid CA %s/%s - missing tls.crt", namespace, name)
	}
	caCert, err := DecodeCertificate(caCertData)
	if err != nil {
		return nil, nil, err
	}
	caKeyData, ok := caSecret.Data["tls.key"]
	if !ok || len(caKeyData) == 0 {
		return nil, nil, fmt.Errorf("invalid CA %s/%s - missing tls.key", namespace, name)
	}
	caKey, err := DecodePrivateKey(caKeyData)
	if err != nil {
		return nil, nil, err
	}
	return caCert, caKey, nil
}
