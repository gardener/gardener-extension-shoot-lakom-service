// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"fmt"
	"strconv"
	"time"

	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/apis/lakom"
	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/constants"

	"github.com/Masterminds/semver/v3"
	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	resourcesv1alpha1 "github.com/gardener/gardener/pkg/apis/resources/v1alpha1"
	kubeapiserverconstants "github.com/gardener/gardener/pkg/component/kubernetes/apiserver/constants"
	monitoringutils "github.com/gardener/gardener/pkg/component/observability/monitoring/utils"
	"github.com/gardener/gardener/pkg/resourcemanager/controller/garbagecollector/references"
	"github.com/gardener/gardener/pkg/utils"
	gardenerutils "github.com/gardener/gardener/pkg/utils/gardener"
	kubernetesutils "github.com/gardener/gardener/pkg/utils/kubernetes"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	vpaautoscalingv1 "k8s.io/autoscaler/vertical-pod-autoscaler/pkg/apis/autoscaling.k8s.io/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	operations = []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}

	podsRule                  = admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods", "pods/ephemeralcontainers"}}
	extensionsRule            = admissionregistrationv1.Rule{APIGroups: []string{"operator.gardener.cloud"}, APIVersions: []string{"v1alpha1"}, Resources: []string{"extensions"}}
	controllerDeploymentsRule = admissionregistrationv1.Rule{APIGroups: []string{"core.gardener.cloud"}, APIVersions: []string{"v1"}, Resources: []string{"controllerdeployments"}}
	gardenletsRule            = admissionregistrationv1.Rule{APIGroups: []string{"seedmanagement.gardener.cloud"}, APIVersions: []string{"v1alpha1"}, Resources: []string{"gardenlets"}}

	shootWebhookRules         = addForCreateUpdate(podsRule)
	seedWebhookRules          = addForCreateUpdate(podsRule)
	gardenRuntimeWebhookRules = addForCreateUpdate(podsRule, extensionsRule)
	gardenVirtualWebhookRules = addForCreateUpdate(controllerDeploymentsRule, gardenletsRule)
)

func addForCreateUpdate(rules ...admissionregistrationv1.Rule) []admissionregistrationv1.RuleWithOperations {
	res := make([]admissionregistrationv1.RuleWithOperations, 0, len(rules))
	for _, rule := range rules {
		res = append(res, admissionregistrationv1.RuleWithOperations{
			Operations: operations,
			Rule:       rule,
		})
	}
	return res
}

// getWebhookObjects builds the webhook configuration objects for a given set of webhook rules and options.
func getWebhookObjects(
	webhookOptions webhookOptions,
	webhookRules []admissionregistrationv1.RuleWithOperations,
	serviceName,
	extensionNamespace string,
) []client.Object {
	clientConfigFor := func(path string) admissionregistrationv1.WebhookClientConfig {
		return getWebhookClientConfig(webhookOptions.useServiceClientConfig, webhookOptions.caBundle, extensionNamespace, serviceName, path)
	}

	var (
		matchPolicy       = admissionregistrationv1.Equivalent
		sideEffectClass   = admissionregistrationv1.SideEffectClassNone
		failurePolicy     = admissionregistrationv1.Fail
		timeOutSeconds    = ptr.To[int32](25)
		namespaceSelector = webhookOptions.namespaceSelector
		objectSelector    = webhookOptions.objectSelector
		objects           = []client.Object{
			&admissionregistrationv1.MutatingWebhookConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name:   webhookOptions.configName,
					Labels: utils.MergeStringMaps(getLabels(), map[string]string{v1beta1constants.LabelExcludeWebhookFromRemediation: "true"}),
				},
				Webhooks: []admissionregistrationv1.MutatingWebhook{{
					Name:                    "resolve-tag.lakom.service.extensions.gardener.cloud",
					Rules:                   webhookRules,
					FailurePolicy:           &failurePolicy,
					MatchPolicy:             &matchPolicy,
					SideEffects:             &sideEffectClass,
					TimeoutSeconds:          timeOutSeconds,
					AdmissionReviewVersions: []string{"v1"},
					ClientConfig:            clientConfigFor(constants.LakomResolveTagPath),
					NamespaceSelector:       &namespaceSelector,
					ObjectSelector:          &objectSelector,
				}},
			},
			&admissionregistrationv1.ValidatingWebhookConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name:   webhookOptions.configName,
					Labels: utils.MergeStringMaps(getLabels(), map[string]string{v1beta1constants.LabelExcludeWebhookFromRemediation: "true"}),
				},
				Webhooks: []admissionregistrationv1.ValidatingWebhook{{
					Name:                    "verify-signature.lakom.service.extensions.gardener.cloud",
					Rules:                   webhookRules,
					FailurePolicy:           &failurePolicy,
					MatchPolicy:             &matchPolicy,
					SideEffects:             &sideEffectClass,
					TimeoutSeconds:          timeOutSeconds,
					AdmissionReviewVersions: []string{"v1"},
					ClientConfig:            clientConfigFor(constants.LakomVerifyCosignSignaturePath),
					NamespaceSelector:       &namespaceSelector,
					ObjectSelector:          &objectSelector,
				}},
			},
		}
	)

	return objects
}

// lakomResourceOptions parameterizes getLakomObjects across deployment flavours.
type lakomResourceOptions struct {
	replicas                    *int32
	serverTLSSecretName         string
	lakomPublicKeysConfig       string
	image                       string
	useOnlyImagePullSecrets     bool
	allowUntrustedImages        bool
	allowInsecureRegistries     bool
	topologyAwareRoutingEnabled bool
	k8sVersion                  string

	serviceName           string
	namespace             string
	podLabels             map[string]string
	deploymentLabels      map[string]string
	deploymentAnnotations map[string]string
	priorityClassName     string
	prometheusInstance    string

	// dashboardType empty means that no dashboard is deployed.
	dashboardType      string
	dashboardNamespace string

	// apiserverAdmissionObservability requires the scraping Prometheus to also scrape the apiserver calling the webhook.
	apiserverAdmissionObservability bool

	// crossNamespaceScrape is set if the scraping Prometheus runs in another namespace (garden) than the Service.
	crossNamespaceScrape bool

	// seedScrapeEgressPolicy is set for the seed flavour only, as GRM does not manage NetworkPolicies for kube-system.
	seedScrapeEgressPolicy bool

	useInClusterAuth      bool
	genericKubeconfigName string
	accessSecretName      string
}

// getLakomObjects builds the full lakom workload for a single flavour and
// returns the assembled objects.
func getLakomObjects(opts lakomResourceOptions) ([]client.Object, error) {
	var (
		tcpProto                 = corev1.ProtocolTCP
		serverPort               = intstr.FromInt32(10250)
		metricsPort              = intstr.FromInt32(8080)
		healthPort               = intstr.FromInt32(8081)
		cacheTTL                 = time.Minute * 10
		cacheRefreshInterval     = time.Second * 30
		lakomConfigDir           = "/etc/lakom/config"
		lakomConfigConfigMapName = opts.serviceName + "-lakom-config"
		webhookTLSCertDir        = "/etc/lakom/tls"
		requestMemory            = resource.MustParse("25M")
		vpaUpdateMode            = vpaautoscalingv1.UpdateModeInPlaceOrRecreate
	)

	lakomConfigConfigMap := corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      lakomConfigConfigMapName,
			Namespace: opts.namespace,
			Labels:    getLabels(),
		},
		Data: map[string]string{
			"config.yaml": opts.lakomPublicKeysConfig,
		},
	}

	if err := kubernetesutils.MakeUnique(&lakomConfigConfigMap); err != nil {
		return nil, err
	}

	args := []string{
		"--cache-ttl=" + cacheTTL.String(),
		"--cache-refresh-interval=" + cacheRefreshInterval.String(),
		"--lakom-config-path=" + lakomConfigDir + "/config.yaml",
		"--tls-cert-dir=" + webhookTLSCertDir,
		"--health-bind-address=:" + healthPort.String(),
		"--metrics-bind-address=:" + metricsPort.String(),
		"--port=" + serverPort.String(),
		"--use-only-image-pull-secrets=" + strconv.FormatBool(opts.useOnlyImagePullSecrets),
		"--insecure-allow-untrusted-images=" + strconv.FormatBool(opts.allowUntrustedImages),
		"--insecure-allow-insecure-registries=" + strconv.FormatBool(opts.allowInsecureRegistries),
	}
	if !opts.useInClusterAuth {
		args = append(args, "--kubeconfig="+gardenerutils.PathGenericKubeconfig)
	}

	lakomDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        opts.serviceName,
			Namespace:   opts.namespace,
			Annotations: opts.deploymentAnnotations,
			Labels: utils.MergeStringMaps(getLabels(), map[string]string{
				resourcesv1alpha1.HighAvailabilityConfigType: resourcesv1alpha1.HighAvailabilityConfigTypeServer,
			}),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas:             opts.replicas,
			RevisionHistoryLimit: ptr.To[int32](2),
			Selector:             &metav1.LabelSelector{MatchLabels: opts.podLabels},
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxUnavailable: &intstr.IntOrString{Type: intstr.Int, IntVal: 0},
					MaxSurge:       &intstr.IntOrString{Type: intstr.Int, IntVal: 1},
				},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: opts.deploymentLabels,
				},
				Spec: corev1.PodSpec{
					Affinity: &corev1.Affinity{
						PodAntiAffinity: &corev1.PodAntiAffinity{
							PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
								Weight: 100,
								PodAffinityTerm: corev1.PodAffinityTerm{
									TopologyKey:   corev1.LabelHostname,
									LabelSelector: &metav1.LabelSelector{MatchLabels: opts.podLabels},
								},
							}},
						},
					},
					AutomountServiceAccountToken: &opts.useInClusterAuth,
					ServiceAccountName:           opts.serviceName,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: ptr.To(true),
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{{
						Name:            constants.ApplicationName,
						Image:           opts.image,
						ImagePullPolicy: corev1.PullIfNotPresent,
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: ptr.To(false),
							Privileged:               ptr.To(false),
						},
						Args: args,
						Ports: []corev1.ContainerPort{
							{
								Name:          "https",
								Protocol:      tcpProto,
								ContainerPort: serverPort.IntVal,
							},
							{
								Name:          "metrics",
								Protocol:      tcpProto,
								ContainerPort: metricsPort.IntVal,
							},
						},
						LivenessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path:   "/healthz",
									Port:   healthPort,
									Scheme: corev1.URISchemeHTTP,
								},
							},
							InitialDelaySeconds: 10,
						},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path:   "/readyz",
									Port:   healthPort,
									Scheme: corev1.URISchemeHTTP,
								},
							},
							InitialDelaySeconds: 5,
						},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceMemory: requestMemory,
							},
						},
						VolumeMounts: []corev1.VolumeMount{
							{
								Name:      "lakom-config",
								MountPath: lakomConfigDir,
								ReadOnly:  true,
							},
							{
								Name:      "lakom-server-tls",
								ReadOnly:  true,
								MountPath: webhookTLSCertDir,
							},
						},
					}},
					PriorityClassName: opts.priorityClassName,
					Volumes: []corev1.Volume{
						{
							Name: "lakom-config",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: lakomConfigConfigMap.Name,
									},
								},
							},
						},
						{
							Name: "lakom-server-tls",
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName: opts.serverTLSSecretName,
								},
							},
						},
					},
				},
			},
		},
	}
	lakomDeployment.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind("Deployment"))

	if !opts.useInClusterAuth {
		if err := gardenerutils.InjectGenericKubeconfig(lakomDeployment, opts.genericKubeconfigName, opts.accessSecretName); err != nil {
			return nil, err
		}
	}

	if err := references.InjectAnnotations(lakomDeployment); err != nil {
		return nil, err
	}

	serviceAnnotations := map[string]string{
		scrapeTargetsAllowedPortsAnnotation(opts.prometheusInstance):                 `[{"protocol":"TCP","port":` + metricsPort.String() + `}]`,
		"networking.resources.gardener.cloud/from-all-webhook-targets-allowed-ports": `[{"protocol":"TCP","port":` + serverPort.String() + `}]`,
	}
	if opts.crossNamespaceScrape {
		serviceAnnotations["networking.resources.gardener.cloud/namespace-selectors"] = `[{"matchLabels":{"kubernetes.io/metadata.name":"garden"}}]`
		serviceAnnotations["networking.resources.gardener.cloud/pod-label-selector-namespace-alias"] = "extensions"

		// The runtime kube-apiserver runs in the host network, hence it cannot be matched by a pod selector.
		serviceAnnotations["networking.resources.gardener.cloud/from-world-to-ports"] = `[{"protocol":"TCP","port":` + serverPort.String() + `}]`
	}

	lakomService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        opts.serviceName,
			Namespace:   opts.namespace,
			Labels:      getLabels(),
			Annotations: serviceAnnotations,
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: opts.podLabels,
			Ports: []corev1.ServicePort{
				{
					Name:       "https",
					Protocol:   tcpProto,
					Port:       443,
					TargetPort: serverPort,
				},
				{
					Name:       "metrics",
					Protocol:   tcpProto,
					Port:       2718,
					TargetPort: metricsPort,
				},
			},
		},
	}

	version, err := semver.NewVersion(opts.k8sVersion)
	if err != nil {
		return nil, fmt.Errorf("failed to parse k8s version %q as semantic version: %w", opts.k8sVersion, err)
	}
	gardenerutils.ReconcileTopologyAwareRoutingSettings(lakomService, opts.topologyAwareRoutingEnabled, version)

	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.serviceName,
			Namespace: opts.namespace,
			Labels:    getLabels(),
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MaxUnavailable:             ptr.To(intstr.FromInt32(1)),
			Selector:                   &metav1.LabelSelector{MatchLabels: opts.podLabels},
			UnhealthyPodEvictionPolicy: ptr.To(policyv1.AlwaysAllow),
		},
	}

	objects := []client.Object{}
	objects = append(objects,
		lakomDeployment,
		pdb,
		&lakomConfigConfigMap,
		&corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name:      opts.serviceName,
				Namespace: opts.namespace,
				Labels:    getLabels(),
			},
			AutomountServiceAccountToken: &opts.useInClusterAuth,
		},
	)
	objects = append(objects,
		lakomService,
		&vpaautoscalingv1.VerticalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{
				Name:      opts.serviceName,
				Namespace: opts.namespace,
				Labels:    getLabels(),
			},
			Spec: vpaautoscalingv1.VerticalPodAutoscalerSpec{
				ResourcePolicy: &vpaautoscalingv1.PodResourcePolicy{
					ContainerPolicies: []vpaautoscalingv1.ContainerResourcePolicy{
						{
							ContainerName: constants.ApplicationName,
							ControlledResources: &[]corev1.ResourceName{
								corev1.ResourceMemory,
							},
						},
					},
				},
				TargetRef: &autoscalingv1.CrossVersionObjectReference{
					APIVersion: lakomDeployment.APIVersion,
					Kind:       lakomDeployment.Kind,
					Name:       lakomDeployment.Name,
				},
				UpdatePolicy: &vpaautoscalingv1.PodUpdatePolicy{
					UpdateMode: &vpaUpdateMode,
				},
			},
		},
	)

	objects = append(objects,
		&monitoringv1.ServiceMonitor{
			ObjectMeta: monitoringutils.ConfigObjectMeta(opts.serviceName, opts.namespace, opts.prometheusInstance),
			Spec: monitoringv1.ServiceMonitorSpec{
				// Must match the Service labels, opts.podLabels may contain labels the Service does not have.
				Selector: metav1.LabelSelector{MatchLabels: getLabels()},
				Endpoints: []monitoringv1.Endpoint{{
					Port:                 "metrics",
					MetricRelabelConfigs: monitoringutils.StandardMetricRelabelConfig("lakom_.*", "controller_runtime_webhook_.*"),
				}},
			},
		},
		newPrometheusRule(opts.serviceName, opts.namespace, opts.prometheusInstance, opts.apiserverAdmissionObservability),
	)

	if opts.seedScrapeEgressPolicy {
		objects = append(objects, newSeedScrapeEgressNetworkPolicy(opts.serviceName, opts.namespace, opts.podLabels, metricsPort))
	}

	if opts.dashboardType != "" {
		objects = append(objects, newDashboardConfigMap(
			opts.serviceName,
			opts.dashboardNamespace,
			opts.dashboardType,
			dashboardUID(opts.dashboardType),
			dashboardTitle(opts.dashboardType),
			opts.apiserverAdmissionObservability,
		))
	}

	return objects, nil
}

func getShootRuntimeObjects(
	clusterCtx *clusterContext,
	lakomReplicas *int32,
	serviceName,
	shootAccessSecretName,
	serverTLSSecretName string,
	useOnlyImagePullSecrets,
	allowUntrustedImages,
	allowInsecureRegistries bool,
) ([]client.Object, error) {
	baseLabels := getLabels()
	deploymentLabels := utils.MergeStringMaps(baseLabels, map[string]string{
		v1beta1constants.LabelNetworkPolicyToDNS:                                                                    v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPublicNetworks:                                                         v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPrivateNetworks:                                                        v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToBlockedCIDRs:                                                           v1beta1constants.LabelNetworkPolicyAllowed,
		gardenerutils.NetworkPolicyLabel(v1beta1constants.DeploymentNameKubeAPIServer, kubeapiserverconstants.Port): v1beta1constants.LabelNetworkPolicyAllowed,
	})

	return getLakomObjects(lakomResourceOptions{
		replicas:                        lakomReplicas,
		serverTLSSecretName:             serverTLSSecretName,
		lakomPublicKeysConfig:           string(clusterCtx.lakomPublicKeysConfig),
		image:                           clusterCtx.image,
		useOnlyImagePullSecrets:         useOnlyImagePullSecrets,
		allowUntrustedImages:            allowUntrustedImages,
		allowInsecureRegistries:         allowInsecureRegistries,
		topologyAwareRoutingEnabled:     clusterCtx.topologyAwareRoutingEnabled,
		k8sVersion:                      clusterCtx.kubernetesVersion,
		serviceName:                     serviceName,
		namespace:                       clusterCtx.namespace,
		podLabels:                       baseLabels,
		deploymentLabels:                deploymentLabels,
		priorityClassName:               v1beta1constants.PriorityClassNameShootControlPlane300,
		prometheusInstance:              "shoot",
		dashboardType:                   "shoot",
		dashboardNamespace:              clusterCtx.namespace,
		apiserverAdmissionObservability: true,
		genericKubeconfigName:           clusterCtx.genericTokenKubeconfigName,
		accessSecretName:                shootAccessSecretName,
	})
}

func getSeedRuntimeObjects(
	clusterCtx *clusterContext,
	lakomReplicas *int32,
	serverTLSSecretName string,
	useOnlyImagePullSecrets,
	allowUntrustedImages,
	allowInsecureRegistries bool,
) ([]client.Object, error) {
	baseLabels := getLabels()
	deploymentLabels := utils.MergeStringMaps(baseLabels, map[string]string{
		v1beta1constants.LabelNetworkPolicyToDNS:              v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPublicNetworks:   v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToRuntimeAPIServer: v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToBlockedCIDRs:     v1beta1constants.LabelNetworkPolicyAllowed,
	})
	return getLakomObjects(lakomResourceOptions{
		replicas:                    lakomReplicas,
		serverTLSSecretName:         serverTLSSecretName,
		lakomPublicKeysConfig:       string(clusterCtx.lakomPublicKeysConfig),
		image:                       clusterCtx.image,
		useOnlyImagePullSecrets:     useOnlyImagePullSecrets,
		allowUntrustedImages:        allowUntrustedImages,
		allowInsecureRegistries:     allowInsecureRegistries,
		topologyAwareRoutingEnabled: clusterCtx.topologyAwareRoutingEnabled,
		k8sVersion:                  clusterCtx.kubernetesVersion,
		serviceName:                 constants.SeedExtensionServiceName,
		namespace:                   metav1.NamespaceSystem,
		podLabels:                   getLabels(),
		deploymentLabels:            deploymentLabels,
		// TODO(h-mavrodiev): Remove the DeleteOnInvalidUpdate annotation once all seeds have migrated off the legacy
		// seed bootstrap controller.
		deploymentAnnotations: map[string]string{
			resourcesv1alpha1.DeleteOnInvalidUpdate: "true",
		},
		priorityClassName:      v1beta1constants.PriorityClassNameSeedSystem900,
		prometheusInstance:     "seed",
		dashboardType:          "seed",
		dashboardNamespace:     v1beta1constants.GardenNamespace,
		crossNamespaceScrape:   true,
		seedScrapeEgressPolicy: true,
		useInClusterAuth:       true,
	})
}

func getGardenVirtualObjects(
	clusterCtx *clusterContext,
	lakomReplicas *int32,
	accessSecretName string,
	useOnlyImagePullSecrets,
	allowUntrustedImages,
	allowInsecureRegistries bool,
) ([]client.Object, error) {
	baseLabels := getGardenPodLabels(true)
	deploymentLabels := utils.MergeStringMaps(baseLabels, map[string]string{
		v1beta1constants.LabelNetworkPolicyToDNS:                                                                    v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPublicNetworks:                                                         v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPrivateNetworks:                                                        v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToBlockedCIDRs:                                                           v1beta1constants.LabelNetworkPolicyAllowed,
		gardenerutils.NetworkPolicyLabel(v1beta1constants.DeploymentNameKubeAPIServer, kubeapiserverconstants.Port): v1beta1constants.LabelNetworkPolicyAllowed,
	})

	return getLakomObjects(lakomResourceOptions{
		replicas:                    lakomReplicas,
		serverTLSSecretName:         clusterCtx.generatedSecrets[constants.GardenVirtualWebhookTLSSecretName].Name,
		lakomPublicKeysConfig:       string(clusterCtx.lakomPublicKeysConfig),
		image:                       clusterCtx.image,
		useOnlyImagePullSecrets:     useOnlyImagePullSecrets,
		allowUntrustedImages:        allowUntrustedImages,
		allowInsecureRegistries:     allowInsecureRegistries,
		topologyAwareRoutingEnabled: clusterCtx.topologyAwareRoutingEnabled,
		k8sVersion:                  clusterCtx.kubernetesVersion,
		serviceName:                 constants.GardenVirtualExtensionServiceName,
		namespace:                   clusterCtx.namespace,
		podLabels:                   baseLabels,
		deploymentLabels:            deploymentLabels,
		priorityClassName:           v1beta1constants.PriorityClassNameGardenSystem200,
		prometheusInstance:          "garden",
		genericKubeconfigName:       clusterCtx.genericTokenKubeconfigName,
		accessSecretName:            accessSecretName,
	})
}

func getGardenRuntimeObjects(
	clusterCtx *clusterContext,
	lakomReplicas *int32,
	serverTLSSecretName string,
	useOnlyImagePullSecrets,
	allowUntrustedImages,
	allowInsecureRegistries bool,
) ([]client.Object, error) {
	baseLabels := getGardenPodLabels(false)
	deploymentLabels := utils.MergeStringMaps(baseLabels, map[string]string{
		v1beta1constants.LabelNetworkPolicyToDNS:              v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPublicNetworks:   v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPrivateNetworks:  v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToRuntimeAPIServer: v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToBlockedCIDRs:     v1beta1constants.LabelNetworkPolicyAllowed,
	})
	// garden-runtime and garden-virtual share the garden Prometheus, so only this one gets the apiserver panels/alert.
	return getLakomObjects(lakomResourceOptions{
		replicas:                        lakomReplicas,
		serverTLSSecretName:             serverTLSSecretName,
		lakomPublicKeysConfig:           string(clusterCtx.lakomPublicKeysConfig),
		image:                           clusterCtx.image,
		useOnlyImagePullSecrets:         useOnlyImagePullSecrets,
		allowUntrustedImages:            allowUntrustedImages,
		allowInsecureRegistries:         allowInsecureRegistries,
		topologyAwareRoutingEnabled:     clusterCtx.topologyAwareRoutingEnabled,
		k8sVersion:                      clusterCtx.kubernetesVersion,
		serviceName:                     constants.GardenRuntimeExtensionServiceName,
		namespace:                       constants.LakomSystemNamespaceName,
		podLabels:                       baseLabels,
		deploymentLabels:                deploymentLabels,
		priorityClassName:               v1beta1constants.PriorityClassNameGardenSystem200,
		prometheusInstance:              "garden",
		dashboardType:                   "garden",
		dashboardNamespace:              v1beta1constants.GardenNamespace,
		apiserverAdmissionObservability: true,
		crossNamespaceScrape:            true,
		useInClusterAuth:                true,
	})
}

// getInClusterRBACObjects builds the RBAC that allows the lakom pod's own ServiceAccount to read
// secrets in the cluster it runs in.
func getInClusterRBACObjects(serviceName, namespace string) []client.Object {
	return []client.Object{
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:   serviceName,
				Labels: getLabels(),
			},
			Rules: []rbacv1.PolicyRule{
				{
					APIGroups: []string{""},
					Resources: []string{"secrets"},
					Verbs:     []string{"get"},
				},
			},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:   serviceName,
				Labels: getLabels(),
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: "rbac.authorization.k8s.io",
				Kind:     "ClusterRole",
				Name:     serviceName,
			},
			Subjects: []rbacv1.Subject{
				{
					Kind:      rbacv1.ServiceAccountKind,
					Name:      serviceName,
					Namespace: namespace,
				},
			},
		},
	}
}

// getTargetClusterRBACObjects builds the RBAC that allows lakom to read secrets in a shoot (remote target) cluster
// through the given shoot-access ServiceAccount.
func getTargetClusterRBACObjects(scope lakom.ScopeType, targetAccessServiceAccountName, targetAccessServiceAccountNamespace string, dashboardEnabled bool) []client.Object {
	roleRef := rbacv1.RoleRef{
		APIGroup: "rbac.authorization.k8s.io",
		Kind:     "ClusterRole",
		Name:     constants.LakomResourceReader,
	}
	subjects := []rbacv1.Subject{
		{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      targetAccessServiceAccountName,
			Namespace: targetAccessServiceAccountNamespace,
		},
	}
	annotations := map[string]string{
		resourcesv1alpha1.DeleteOnInvalidUpdate: "true",
	}

	objects := []client.Object{
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:   constants.LakomResourceReader,
				Labels: getLabels(),
			},
			Rules: []rbacv1.PolicyRule{
				{
					APIGroups: []string{""},
					Resources: []string{"secrets"},
					Verbs:     []string{"get"},
				},
			},
		},
	}

	if scope == lakom.Cluster {
		return append(objects, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:        constants.LakomResourceReader,
				Labels:      getLabels(),
				Annotations: annotations,
			},
			RoleRef:  roleRef,
			Subjects: subjects,
		})
	}

	objects = append(objects, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        constants.LakomResourceReader,
			Namespace:   targetAccessServiceAccountNamespace,
			Labels:      getLabels(),
			Annotations: annotations,
		},
		RoleRef:  roleRef,
		Subjects: subjects,
	})

	if dashboardEnabled {
		objects = append(objects, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:        constants.LakomResourceReader,
				Namespace:   kubernetesDashboardNamespaceName,
				Labels:      getLabels(),
				Annotations: annotations,
			},
			RoleRef:  roleRef,
			Subjects: subjects,
		})
	}

	return objects
}

type webhookOptions struct {
	caBundle               []byte
	configName             string
	useServiceClientConfig bool
	namespaceSelector      metav1.LabelSelector
	objectSelector         metav1.LabelSelector
}

func shootWebhookOptions(scope lakom.ScopeType, dashboardEnabled bool, caBundle []byte) webhookOptions {
	return webhookOptions{
		caBundle:          caBundle,
		configName:        constants.WebhookConfigurationName,
		namespaceSelector: scopeToNamespaceSelector(scope, dashboardEnabled),
		objectSelector:    scopeToObjectSelector(scope),
	}
}

func seedWebhookOptions(caBundle []byte) webhookOptions {
	return webhookOptions{
		caBundle:               caBundle,
		configName:             constants.SeedWebhookConfigurationName,
		useServiceClientConfig: true,
		namespaceSelector: metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{
				Key:      corev1.LabelMetadataName,
				Operator: metav1.LabelSelectorOpNotIn,
				Values: []string{
					metav1.NamespaceSystem,
				},
			},
		}},
	}
}

func gardenRuntimeWebhookOptions(caBundle []byte) webhookOptions {
	return webhookOptions{
		caBundle:               caBundle,
		configName:             constants.GardenRuntimeWebhookConfigurationName,
		useServiceClientConfig: true,
		namespaceSelector: metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{
				Key:      corev1.LabelMetadataName,
				Operator: metav1.LabelSelectorOpNotIn,
				Values: []string{
					constants.LakomSystemNamespaceName,
					metav1.NamespaceSystem,
				},
			},
		}},
	}
}

func gardenVirtualWebhookOptions(caBundle []byte) webhookOptions {
	return webhookOptions{
		caBundle:   caBundle,
		configName: constants.GardenVirtualWebhookConfigurationName,
	}
}

// getClientConfig builds a webhook client config
func getWebhookClientConfig(useServiceClientConfig bool, caBundle []byte, namespace, serviceName, path string) admissionregistrationv1.WebhookClientConfig {
	if useServiceClientConfig {
		return admissionregistrationv1.WebhookClientConfig{
			Service: &admissionregistrationv1.ServiceReference{
				Namespace: namespace,
				Name:      serviceName,
				Path:      &path,
			},
			CABundle: caBundle,
		}
	}

	url := fmt.Sprintf("https://%s.%s%s", serviceName, namespace, path)
	return admissionregistrationv1.WebhookClientConfig{
		URL:      &url,
		CABundle: caBundle,
	}
}

func scopeToObjectSelector(scope lakom.ScopeType) metav1.LabelSelector {
	if scope == lakom.KubeSystemManagedByGardener {
		return metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{
				Key:      resourcesv1alpha1.ManagedBy,
				Operator: metav1.LabelSelectorOpIn,
				Values:   []string{"gardener"},
			},
		}}
	}

	return metav1.LabelSelector{}
}

func scopeToNamespaceSelector(scope lakom.ScopeType, dashboardEnabled bool) metav1.LabelSelector {
	if scope == lakom.Cluster {
		return metav1.LabelSelector{}
	}

	namespaces := []string{metav1.NamespaceSystem}
	if dashboardEnabled {
		// TODO(vpnachev): Remove after support for shoots using kubernetes version <v1.35.0 is dropped,
		// i.e. the support for the kubernetes dashboard addon is removed.
		namespaces = append(namespaces, kubernetesDashboardNamespaceName)
	}

	return metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{
			Key:      corev1.LabelMetadataName,
			Operator: metav1.LabelSelectorOpIn,
			Values:   namespaces,
		},
	}}
}
