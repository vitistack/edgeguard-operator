/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1alpha1 "github.com/vitistack/edgeguard-operator/api/v1alpha1"
)

var _ = Describe("Service Controller", func() {
	const namespace = "default"
	ctx := context.Background()

	const annotatedNode = "auto-policy-node"

	newReconciler := func() *ServiceReconciler {
		return &ServiceReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), APIReader: k8sClient}
	}

	createService := func(name string, annotations map[string]string) *corev1.Service {
		svc := &corev1.Service{
			Name: name, Namespace: namespace, Annotations: annotations,
			Spec: corev1.ServiceSpec{
				Type:  corev1.ServiceTypeLoadBalancer,
				Ports: []corev1.ServicePort{{Name: portNameHTTPS, Port: 443}},
			},
		}
		Expect(k8sClient.Create(ctx, svc)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, svc) })
		return svc
	}

	createEndpointSlice := func(serviceName, nodeName string) {
		slice := &discoveryv1.EndpointSlice{
			Name:        serviceName + "-abc",
			Namespace:   namespace,
			Labels:      map[string]string{discoveryv1.LabelServiceName: serviceName},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{{
				Addresses: []string{"10.0.0.1"},
				NodeName:  &nodeName,
			}},
		}
		Expect(k8sClient.Create(ctx, slice)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, slice) })
	}

	createNode := func(name string, annotations map[string]string) {
		node := &corev1.Node{Name: name, Annotations: annotations}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, node)).To(Succeed()) })
	}

	expectNoPolicy := func(name string) {
		err := k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name},
			&securityv1alpha1.EdgePolicy{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
	}

	reconcileService := func(name string) reconcile.Result {
		result, err := newReconciler().Reconcile(ctx, reconcile.Request{
			Namespace: namespace, Name: name,
		})
		Expect(err).NotTo(HaveOccurred())
		return result
	}

	BeforeEach(func() {
		createNode(annotatedNode, map[string]string{
			nodeAZAnnotation:      "az1",
			nodeCountryAnnotation: "no",
			nodeRegionAnnotation:  "central",
		})
	})

	It("creates an EdgePolicy with the datacenter from the Node running the Service", func() {
		createNode("auto-other-node", map[string]string{
			nodeAZAnnotation:      "az2",
			nodeCountryAnnotation: "no",
			nodeRegionAnnotation:  "east",
		})
		svc := createService("auto-inet", map[string]string{zoneAnnotation: autoCreateZone})
		createEndpointSlice(svc.Name, annotatedNode)
		Expect(reconcileService(svc.Name)).To(Equal(reconcile.Result{}))

		policy := &securityv1alpha1.EdgePolicy{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: svc.Name}, policy)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, policy) })
		Expect(policy.Spec.Datacenter).To(Equal("no-central-az1"))
		Expect(policy.Spec.TargetRef).To(Equal(securityv1alpha1.TargetReference{
			APIVersion: "v1", Kind: kindService, Name: svc.Name,
		}))
		Expect(policy.Spec.Filter).NotTo(BeNil())
		Expect(policy.Spec.Filter.Enabled).To(BeTrue())
		Expect(policy.Labels).To(HaveKeyWithValue(autoCreatedLabel, "true"))
		Expect(metav1.IsControlledBy(policy, svc)).To(BeTrue())

		By("deleting the EdgePolicy once the Service no longer opts in")
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: svc.Name}, svc)).To(Succeed())
		svc.Annotations[zoneAnnotation] = "intern"
		Expect(k8sClient.Update(ctx, svc)).To(Succeed())
		reconcileService(svc.Name)
		expectNoPolicy(svc.Name)
	})

	It("does not create an EdgePolicy for a Service without the inet zone", func() {
		svc := createService("auto-not-inet", nil)
		createEndpointSlice(svc.Name, annotatedNode)
		reconcileService(svc.Name)
		expectNoPolicy(svc.Name)
	})

	It("leaves an existing EdgePolicy that is not controlled by the Service untouched", func() {
		const name = "auto-existing"
		existing := &securityv1alpha1.EdgePolicy{
			Name: name, Namespace: namespace,
			Spec: securityv1alpha1.EdgePolicySpec{
				TargetRef:  securityv1alpha1.TargetReference{APIVersion: "v1", Kind: kindService, Name: name},
				Datacenter: dcEast,
				DDoS:       &securityv1alpha1.DDoSSpec{Enabled: true},
			},
		}
		Expect(k8sClient.Create(ctx, existing)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, existing) })

		svc := createService(name, map[string]string{zoneAnnotation: autoCreateZone})
		reconcileService(svc.Name)

		By("removing the annotation, which must not delete a user-managed EdgePolicy")
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, svc)).To(Succeed())
		delete(svc.Annotations, zoneAnnotation)
		Expect(k8sClient.Update(ctx, svc)).To(Succeed())
		reconcileService(svc.Name)

		policy := &securityv1alpha1.EdgePolicy{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, policy)).To(Succeed())
		Expect(policy.Spec.Datacenter).To(Equal(dcEast))
		Expect(policy.OwnerReferences).To(BeEmpty())
	})

	It("does nothing when the Node running the Service lacks the datacenter annotations", func() {
		createNode("auto-bare-node", map[string]string{nodeCountryAnnotation: "no"})
		svc := createService("auto-bare", map[string]string{zoneAnnotation: autoCreateZone})
		createEndpointSlice(svc.Name, "auto-bare-node")
		Expect(reconcileService(svc.Name)).To(Equal(reconcile.Result{}))
		expectNoPolicy(svc.Name)
	})

	It("does nothing while the Service has no endpoint on a Node", func() {
		svc := createService("auto-no-endpoints", map[string]string{zoneAnnotation: autoCreateZone})
		Expect(reconcileService(svc.Name)).To(Equal(reconcile.Result{}))
		expectNoPolicy(svc.Name)
	})
})
