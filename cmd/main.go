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

package main

import (
	"crypto/tls"
	"flag"
	"os"
	"strconv"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	securityv1alpha1 "github.com/vitistack/edgeguard-operator/api/v1alpha1"
	"github.com/vitistack/edgeguard-operator/internal/controller"
	"github.com/vitistack/edgeguard-operator/internal/upstream"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(securityv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// envBool reads a boolean environment variable, accepting the forms understood by
// strconv.ParseBool (1, t, T, TRUE, true, ...). An unset or unparseable value is
// treated as false.
func envBool(name string) bool {
	v, err := strconv.ParseBool(os.Getenv(name))
	return err == nil && v
}

// envDuration reads a Go duration environment variable (e.g. "2s", "500ms", "1m").
// An unset or unparseable value yields the supplied default, so a typo falls back to
// the built-in cadence rather than silently disabling the budget.
func envDuration(name string, def time.Duration) time.Duration {
	v, err := time.ParseDuration(os.Getenv(name))
	if err != nil {
		return def
	}
	return v
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var webhookPort int
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var upstreamURL string
	var disableUpstreamReporting bool
	var upstreamInsecureSkipVerify bool
	var upstreamCABundle string
	var upstreamReportingStatusQueue bool
	var upstreamStatusQueuePollInterval time.Duration
	var upstreamStatusQueuePollTimeout time.Duration
	var autoCreateEdgePolicy bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port the webhook server listens on. "+
		"Defaults to 9443. Set -1 to disable the webhook server.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&upstreamURL, "upstream-url", os.Getenv("UPSTREAM_API_URL"),
		"Base URL of the external API that receives port-discovery reports. "+
			"Defaults to the UPSTREAM_API_URL environment variable; leave empty to disable upstream reporting.")
	flag.BoolVar(&disableUpstreamReporting, "disable-upstream-reporting", envBool("UPSTREAM_REPORTING_DISABLED"),
		"If set, upstream reporting is disabled and every report is treated as successfully delivered "+
			"(no upstream call, no UpstreamReady=False condition). Defaults to the UPSTREAM_REPORTING_DISABLED "+
			"environment variable. Takes precedence over --upstream-url.")
	flag.BoolVar(&upstreamInsecureSkipVerify, "upstream-insecure-skip-verify", envBool("UPSTREAM_INSECURE_SKIP_VERIFY"),
		"If set, upstream TLS certificate verification is skipped. Defaults to the "+
			"UPSTREAM_INSECURE_SKIP_VERIFY environment variable. Intended for trusted dev/test "+
			"mirrors with self-signed certificates; do not enable in production.")
	flag.StringVar(&upstreamCABundle, "upstream-ca-bundle", os.Getenv("UPSTREAM_CA_BUNDLE"),
		"Path to a PEM CA bundle to trust (in addition to the system store) when verifying the "+
			"upstream TLS certificate, for upstreams fronted by a private/internal CA. Defaults to the "+
			"UPSTREAM_CA_BUNDLE environment variable. Ignored when --upstream-insecure-skip-verify is set.")
	flag.BoolVar(&upstreamReportingStatusQueue, "upstream-reporting-status-queue",
		envBool("UPSTREAM_REPORTING_STATUS_QUEUE"),
		"If set, an accepted report is not treated as final: the upstream is expected to return a "+
			"status URL, which the operator polls until the queued job reports completion or failure. "+
			"Defaults to the UPSTREAM_REPORTING_STATUS_QUEUE environment variable. Ignored when "+
			"--disable-upstream-reporting is set.")
	flag.DurationVar(&upstreamStatusQueuePollInterval, "upstream-reporting-status-queue-poll-interval",
		envDuration("UPSTREAM_REPORTING_STATUS_QUEUE_POLL_INTERVAL", 0),
		"Delay between polls of a report's status URL while the queued job is still pending "+
			"(e.g. 2s, 500ms). Defaults to the UPSTREAM_REPORTING_STATUS_QUEUE_POLL_INTERVAL environment "+
			"variable, or the built-in default when unset. Only used with --upstream-reporting-status-queue.")
	flag.DurationVar(&upstreamStatusQueuePollTimeout, "upstream-reporting-status-queue-poll-timeout",
		envDuration("UPSTREAM_REPORTING_STATUS_QUEUE_POLL_TIMEOUT", 0),
		"How long one report attempt polls the status URL for a terminal state before giving up and "+
			"letting the controller requeue (e.g. 30s, 2m). Defaults to the "+
			"UPSTREAM_REPORTING_STATUS_QUEUE_POLL_TIMEOUT environment variable, or the built-in default "+
			"when unset. Only used with --upstream-reporting-status-queue.")
	flag.BoolVar(&autoCreateEdgePolicy, "auto-create-edgepolicy", envBool("AUTO_CREATE_EDGEPOLICY"),
		"If set, an EdgePolicy named after the Service is created in its namespace for every Service "+
			"annotated with ipam.vitistack.io/zone: inet. Defaults to the AUTO_CREATE_EDGEPOLICY "+
			"environment variable.")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
		Port:    webhookPort,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "65a4311c.vitistack.io",
		// Read Secrets directly from the API server instead of through the
		// shared informer cache. The controller only ever Gets a single named
		// Secret per reconcile, so caching every Secret cluster-wide is wasteful
		// and would require list/watch RBAC on secrets; an uncached Get needs
		// only get.
		Client: client.Options{
			Cache: &client.CacheOptions{
				DisableFor: []client.Object{&corev1.Secret{}},
			},
		},
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	// Select the upstream reporter. When reporting is explicitly disabled, use a
	// no-op reporter that reports success so the controller behaves as if every
	// report was delivered. Otherwise the reporter reads its base URL from
	// UPSTREAM_API_URL (via --upstream-url); when that is empty the reporter is
	// left unconfigured and the controller surfaces an UpstreamReady=False
	// condition on affected policies instead of silently dropping reports.
	var reporter upstream.Reporter
	switch {
	case disableUpstreamReporting:
		reporter = upstream.NoopReporter{}
		setupLog.Info("Upstream port reporting disabled; reports are treated as successfully delivered")
	default:
		httpReporter, err := upstream.NewHTTPReporterWithCA(upstreamURL, upstreamInsecureSkipVerify, upstreamCABundle)
		if err != nil {
			setupLog.Error(err, "Failed to configure upstream reporter")
			os.Exit(1)
		}
		reporter = httpReporter
		if upstreamURL != "" {
			setupLog.Info("Upstream port reporting enabled", "upstream-url", upstreamURL)
		} else {
			setupLog.Info("Upstream port reporting not configured (UPSTREAM_API_URL is empty)")
		}
		httpReporter.ReportingStatusQueue = upstreamReportingStatusQueue
		if upstreamReportingStatusQueue {
			// Queued report and withdrawal jobs are polled non-blocking by the controller
			// at its UpstreamPollInterval (wired from upstreamStatusQueuePollInterval
			// below); the reporter itself no longer blocks on a queued job.
			// upstreamStatusQueuePollTimeout is retained for flag/env compatibility but no
			// longer bounds anything.
			setupLog.Info("Upstream reporting status queue enabled; queued jobs are polled for completion by the controller")
		}
		if upstreamInsecureSkipVerify {
			setupLog.Info("Upstream TLS verification disabled (UPSTREAM_INSECURE_SKIP_VERIFY); " +
				"use only with trusted dev/test mirrors")
		} else if upstreamCABundle != "" {
			setupLog.Info("Trusting additional upstream CA bundle", "upstream-ca-bundle", upstreamCABundle)
		}
	}

	if err := (&controller.EdgePolicyReconciler{
		Client:               mgr.GetClient(),
		Scheme:               mgr.GetScheme(),
		Reporter:             reporter,
		UpstreamPollInterval: upstreamStatusQueuePollInterval,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "edgepolicy")
		os.Exit(1)
	}
	if autoCreateEdgePolicy {
		if err := (&controller.ServiceReconciler{
			Client:    mgr.GetClient(),
			Scheme:    mgr.GetScheme(),
			APIReader: mgr.GetAPIReader(),
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create controller", "controller", "service")
			os.Exit(1)
		}
		setupLog.Info("Automatic EdgePolicy creation enabled for Services annotated with ipam.vitistack.io/zone: inet")
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
