// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"fmt"

	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/constants"

	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	monitoringutils "github.com/gardener/gardener/pkg/component/observability/monitoring/utils"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

const (
	monitoringDashboardConfigMapNameSuffix = "-dashboards"
	monitoringDashboardKey                 = "lakom-dashboard.json"
)

// dashboardUID returns the Plutono dashboard uid for the given dashboard type.
func dashboardUID(dashboardType string) string {
	return "lakom-admission-controller-" + dashboardType
}

// dashboardTitle returns the Plutono dashboard title for the given dashboard type.
func dashboardTitle(dashboardType string) string {
	return "Lakom Admission Controller (" + dashboardType + ")"
}

// scrapeTargetsAllowedPortsAnnotation returns the scrape targets annotation for the given Prometheus instance.
func scrapeTargetsAllowedPortsAnnotation(prometheusInstance string) string {
	switch prometheusInstance {
	case "seed":
		return "networking.resources.gardener.cloud/from-all-seed-scrape-targets-allowed-ports"
	case "garden":
		return "networking.resources.gardener.cloud/from-all-garden-scrape-targets-allowed-ports"
	default: // shoot
		return "networking.resources.gardener.cloud/from-all-scrape-targets-allowed-ports"
	}
}

// newSeedScrapeEgressNetworkPolicy returns the egress policy GRM would derive from the Service annotations, which it
// does not do for kube-system. No ingress policy is needed as kube-system has no deny-all policy.
func newSeedScrapeEgressNetworkPolicy(name, serviceNamespace string, servicePodSelector map[string]string, metricsPort intstr.IntOrString) *networkingv1.NetworkPolicy {
	protocol := corev1.ProtocolTCP
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "egress-to-" + serviceNamespace + "-" + name + "-metrics",
			Namespace: v1beta1constants.GardenNamespace,
			Labels:    getLabels(),
			Annotations: map[string]string{
				v1beta1constants.GardenerDescription: "Allows egress from the seed Prometheus to the " +
					"lakom metrics endpoint in the " + serviceNamespace + " namespace. Hand-authored because " +
					"GRM does not manage NetworkPolicies for Services in " + serviceNamespace + ".",
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{
				"networking.resources.gardener.cloud/to-" + v1beta1constants.LabelNetworkPolicySeedScrapeTargets: v1beta1constants.LabelNetworkPolicyAllowed,
			}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					PodSelector: &metav1.LabelSelector{MatchLabels: servicePodSelector},
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
						corev1.LabelMetadataName: serviceNamespace,
					}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{{
					Protocol: &protocol,
					Port:     &metricsPort,
				}},
			}},
		},
	}
}

// errorRateExpr returns the error rate alert expression. Successes fall back to 0, as the counter has no series
// until it is first incremented.
func errorRateExpr(metricPrefix, selector string) string {
	errs := fmt.Sprintf(`sum(rate(%s_errors_total%s[10m]))`, metricPrefix, selector)
	total := fmt.Sprintf(`sum(rate(%s_total%s[10m]))`, metricPrefix, selector)
	return fmt.Sprintf(`%[1]s / ((%[2]s or vector(0)) + %[1]s) > 0.05`, errs, total)
}

// dashboardDatasourceName returns the datasource name, gardener names the shoot one plain "prometheus".
func dashboardDatasourceName(dashboardType string) string {
	if dashboardType == "shoot" {
		return "prometheus"
	}
	return "prometheus-" + dashboardType
}

// newPrometheusRule returns the PrometheusRule with the lakom alerts. The expressions are scoped to the flavour's
// job, as several flavours can share a Prometheus.
func newPrometheusRule(name, namespace, prometheusName string, includeAPIServerAlerts bool) *monitoringv1.PrometheusRule {
	job := fmt.Sprintf(`{job=%q}`, name)

	rules := []monitoringv1.Rule{
		{
			Alert: "LakomHighSignatureVerificationErrorRate",
			Expr:  intstr.FromString(errorRateExpr("lakom_admission_controller_image_signature_check", job)),
			For:   ptr.To[monitoringv1.Duration]("10m"),
			Labels: map[string]string{
				"service":  constants.ApplicationName,
				"severity": "warning",
			},
			Annotations: map[string]string{
				"summary":     "Lakom has a high image signature verification error rate",
				"description": "The lakom image signature verification error rate is above 5% for the last 10 minutes. Image admission might be failing.",
			},
		},
		{
			Alert: "LakomHighTagResolutionErrorRate",
			Expr:  intstr.FromString(errorRateExpr("lakom_admission_controller_resolved_tags", job)),
			For:   ptr.To[monitoringv1.Duration]("10m"),
			Labels: map[string]string{
				"service":  constants.ApplicationName,
				"severity": "warning",
			},
			Annotations: map[string]string{
				"summary":     "Lakom has a high tag resolution error rate",
				"description": "The lakom image tag-to-digest resolution error rate is above 5% for the last 10 minutes. Image admission might be failing.",
			},
		},
		{
			// Based on up, as the lakom counters have no series until the first check.
			Alert: "LakomDown",
			Expr:  intstr.FromString(fmt.Sprintf(`sum(up%[1]s) == 0 or absent(up%[1]s)`, job)),
			For:   ptr.To[monitoringv1.Duration]("10m"),
			Labels: map[string]string{
				"service":  constants.ApplicationName,
				"severity": "warning",
			},
			Annotations: map[string]string{
				"summary":     "Lakom is down",
				"description": "No lakom instance has been reachable by Prometheus for the last 10 minutes. The lakom admission controller might be down or not scraped.",
			},
		},
	}

	if includeAPIServerAlerts {
		rules = append(rules,
			monitoringv1.Rule{
				Alert: "LakomWebhookCallErrors",
				Expr: intstr.FromString(
					`sum(rate(apiserver_admission_webhook_rejection_count{` + lakomWebhookNameSelector + `,error_type="calling_webhook_error"}[10m])) by (name) > 0`,
				),
				For: ptr.To[monitoringv1.Duration]("10m"),
				Labels: map[string]string{
					"service":  constants.ApplicationName,
					"severity": "warning",
				},
				Annotations: map[string]string{
					"summary":     "The API server cannot call the lakom webhook",
					"description": "The kube-apiserver has been failing to call the lakom admission webhook (error_type=calling_webhook_error) for the last 10 minutes. As the webhook failure policy is Fail, affected pod admissions are being blocked.",
				},
			},
		)
	}

	return &monitoringv1.PrometheusRule{
		ObjectMeta: monitoringutils.ConfigObjectMeta(name, namespace, prometheusName),
		Spec: monitoringv1.PrometheusRuleSpec{
			Groups: []monitoringv1.RuleGroup{{
				Name:  "lakom.rules",
				Rules: rules,
			}},
		},
	}
}

// newDashboardConfigMap returns the ConfigMap holding the lakom Plutono dashboard.
func newDashboardConfigMap(name, namespace, dashboardType, uid, title string, includeAPIServerPanels bool) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s%s", name, monitoringDashboardConfigMapNameSuffix),
			Namespace: namespace,
			Labels: map[string]string{
				"component": constants.ApplicationName,
				"dashboard.monitoring.gardener.cloud/" + dashboardType: "true",
			},
		},
		Data: map[string]string{
			monitoringDashboardKey: lakomDashboard(uid, title, dashboardDatasourceName(dashboardType), includeAPIServerPanels),
		},
	}
}
