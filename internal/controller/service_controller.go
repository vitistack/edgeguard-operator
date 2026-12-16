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
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1alpha1 "github.com/vitistack/edgeguard-operator/api/v1alpha1"
)

// autoCreateZone is the ipam.vitistack.io/zone value that opts a Service into an
// automatically created EdgePolicy.
const autoCreateZone = "inet"

// autoCreatedLabel marks EdgePolicies created by the ServiceReconciler.
const autoCreatedLabel = "edgeguard.vitistack.io/auto-created"

// Node annotations combined into the EdgePolicy datacenter as <country>-<region>-<az>.
const (
	nodeCountryAnnotation = "vitistack.io/country"
	nodeRegionAnnotation  = "vitistack.io/region"
	nodeAZAnnotation      = "vitistack.io/az"
)

// ServiceReconciler automatically creates an EdgePolicy, named after the Service and in
// its namespace, for every Service annotated with ipam.vitistack.io/zone: inet. The
// EdgePolicy is controlled by the Service, so it is garbage collected with it, and it
// is deleted again when the annotation is removed or changed. An existing EdgePolicy
// with the same name that is not controlled by the Service is never modified.
type ServiceReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// APIReader reads the backing Node directly from the API server, so the manager
	// does not need to cache (and watch) every Node in the cluster.
	APIReader client.Reader
}

// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=services/finalizers,verbs=update
// +kubebuilder:rbac:groups=core,resources=nodes,verbs=get
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.vitistack.io,resources=edgepolicies,verbs=get;list;watch;create;delete

// Reconcile ensures an EdgePolicy exists for a Service opted in via the
// ipam.vitistack.io/zone: inet annotation, and removes the one it created otherwise.
func (r *ServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	service := &corev1.Service{}
	if err := r.Get(ctx, req.NamespacedName, service); err != nil {
		// A deleted Service takes its owned EdgePolicy with it via garbage collection.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !service.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	policy := &securityv1alpha1.EdgePolicy{}
	err := r.Get(ctx, req.NamespacedName, policy)
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}
	exists := err == nil

	if !wantsAutoEdgePolicy(service) {
		if exists && metav1.IsControlledBy(policy, service) && policy.DeletionTimestamp.IsZero() {
			if err := r.Delete(ctx, policy); client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
			log.Info("Deleted auto-created EdgePolicy", "edgepolicy", policy.Name)
		}
		return ctrl.Result{}, nil
	}

	if exists {
		if !metav1.IsControlledBy(policy, service) {
			log.V(1).Info("EdgePolicy already exists and is not managed by the Service; leaving it untouched",
				"edgepolicy", policy.Name)
		}
		return ctrl.Result{}, nil
	}

	nodeName, err := r.serviceNodeName(ctx, service)
	if err != nil {
		return ctrl.Result{}, err
	}
	if nodeName == "" {
		// The EndpointSlice watch re-triggers this once a backing Pod is scheduled.
		log.Info("Skipped EdgePolicy creation: Service has no endpoint running on a Node", "service", service.Name)
		return ctrl.Result{}, nil
	}
	node := &corev1.Node{}
	if err := r.apiReader().Get(ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("Skipped EdgePolicy creation: Node running the Service not found", "node", nodeName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	datacenter := datacenterFromNode(node)
	if datacenter == "" {
		log.Info("Skipped EdgePolicy creation: Node running the Service lacks datacenter annotations",
			"service", service.Name, "node", nodeName,
			"annotations", []string{nodeCountryAnnotation, nodeRegionAnnotation, nodeAZAnnotation})
		return ctrl.Result{}, nil
	}

	policy = &securityv1alpha1.EdgePolicy{
		Name:      service.Name,
		Namespace: service.Namespace,
		Labels:    map[string]string{autoCreatedLabel: "true"},
		Spec: securityv1alpha1.EdgePolicySpec{
			TargetRef: securityv1alpha1.TargetReference{
				APIVersion: "v1",
				Kind:       "Service",
				Name:       service.Name,
			},
			Datacenter: datacenter,
			Filter: &securityv1alpha1.FilterSpec{
				Enabled:            true,
				AdditionalPortList: []securityv1alpha1.AdditionalPort{},
			},
			DDoS: &securityv1alpha1.DDoSSpec{
				Enabled:            false,
				Region:             "norway",
				AdditionalCidrList: []string{},
			},
		},
	}
	if err := controllerutil.SetControllerReference(service, policy, r.Scheme); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Create(ctx, policy); err != nil {
		switch {
		case apierrors.IsAlreadyExists(err):
			return ctrl.Result{}, nil
		case apierrors.IsInvalid(err):
			// Retrying cannot help until the Node annotations change.
			log.Error(err, "Failed to create EdgePolicy: rejected by the API server",
				"edgepolicy", policy.Name, "datacenter", datacenter)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	log.Info("Created EdgePolicy for Service", "edgepolicy", policy.Name, "datacenter", datacenter)
	return ctrl.Result{}, nil
}

func (r *ServiceReconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// serviceNodeName returns the name of a Node running one of the Service's backing
// Pods, taken from the Service's EndpointSlices. Ready endpoints are preferred and
// slices are visited in name order so the choice is stable. It returns "" when no
// endpoint is assigned to a Node.
func (r *ServiceReconciler) serviceNodeName(ctx context.Context, service *corev1.Service) (string, error) {
	var slicesList discoveryv1.EndpointSliceList
	if err := r.List(ctx, &slicesList, client.InNamespace(service.Namespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: service.Name}); err != nil {
		return "", err
	}
	items := slicesList.Items
	slices.SortFunc(items, func(a, b discoveryv1.EndpointSlice) int { return strings.Compare(a.Name, b.Name) })

	fallback := ""
	for i := range items {
		for _, ep := range items[i].Endpoints {
			if ep.NodeName == nil || *ep.NodeName == "" {
				continue
			}
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				return *ep.NodeName, nil
			}
			if fallback == "" {
				fallback = *ep.NodeName
			}
		}
	}
	return fallback, nil
}

// datacenterFromNode returns <country>-<region>-<az> from the Node's annotations, or
// "" if any of them is missing or empty.
func datacenterFromNode(node *corev1.Node) string {
	country := node.Annotations[nodeCountryAnnotation]
	region := node.Annotations[nodeRegionAnnotation]
	az := node.Annotations[nodeAZAnnotation]
	if country == "" || region == "" || az == "" {
		return ""
	}
	return fmt.Sprintf("%s-%s-%s", country, region, az)
}

// wantsAutoEdgePolicy reports whether the Service opted in to an auto-created EdgePolicy.
// wantsAutoEdgePolicy reports whether a Service opts in to an auto-created EdgePolicy.
// It returns true when the Service has the ipam.vitistack.io/zone annotation set to "inet"
// and does not explicitly disable auto‑creation via the edgeguard.vitistack.io/auto-create annotation.
func wantsAutoEdgePolicy(obj client.Object) bool {
	ann := obj.GetAnnotations()
	if ann[zoneAnnotation] != autoCreateZone {
		return false
	}
	// If the auto‑create annotation is present and set to "false", treat as disabled.
	if val, ok := ann["edgeguard.vitistack.io/auto-create"]; ok && strings.EqualFold(val, "false") {
		return false
	}
	return true
}

// autoEdgePolicyServicePredicate admits Service events where the opt-in annotation is
// (or was) present, so Services that never opt in are not reconciled.
func autoEdgePolicyServicePredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return wantsAutoEdgePolicy(e.Object) },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(e event.GenericEvent) bool { return wantsAutoEdgePolicy(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return wantsAutoEdgePolicy(e.ObjectOld) || wantsAutoEdgePolicy(e.ObjectNew)
		},
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *ServiceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}, builder.WithPredicates(autoEdgePolicyServicePredicate())).
		// Recreate an auto-created EdgePolicy that is deleted while the Service still opts in.
		Owns(&securityv1alpha1.EdgePolicy{}, builder.WithPredicates(predicate.Funcs{
			CreateFunc: func(event.CreateEvent) bool { return false },
			UpdateFunc: func(event.UpdateEvent) bool { return false },
		})).
		// Endpoints appear (and move between Nodes) after the Service is created.
		Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(r.serviceForEndpointSlice)).
		Named("service").
		Complete(r)
}

// serviceForEndpointSlice maps an EndpointSlice to its owning Service when that Service
// opts in to an auto-created EdgePolicy that does not exist yet.
func (r *ServiceReconciler) serviceForEndpointSlice(ctx context.Context, obj client.Object) []reconcile.Request {
	name := obj.GetLabels()[discoveryv1.LabelServiceName]
	if name == "" {
		return nil
	}
	key := client.ObjectKey{Namespace: obj.GetNamespace(), Name: name}
	service := &corev1.Service{}
	if err := r.Get(ctx, key, service); err != nil || !wantsAutoEdgePolicy(service) {
		return nil
	}
	if err := r.Get(ctx, key, &securityv1alpha1.EdgePolicy{}); err == nil {
		return nil
	}
	return []reconcile.Request{{NamespacedName: key}}
}
