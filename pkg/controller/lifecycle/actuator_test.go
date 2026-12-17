// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"context"
	b64 "encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/apis/config"
	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/apis/lakom"
	lakomv1alpha1 "github.com/gardener/gardener-extension-shoot-lakom-service/pkg/apis/lakom/v1alpha1"
	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/constants"

	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	extensionsv1alpha1 "github.com/gardener/gardener/pkg/apis/extensions/v1alpha1"
	"github.com/gardener/gardener/pkg/client/kubernetes"
	"github.com/gardener/gardener/pkg/resourcemanager/controller/garbagecollector/references"
	"github.com/gardener/gardener/pkg/utils/managedresources"
	"github.com/gardener/gardener/pkg/utils/test"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	jsonserializer "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Actuator", func() {
	DescribeTable("Should get correct number of replicas",
		func(hibernated bool) {
			expectedReplicas := 3
			if hibernated {
				expectedReplicas = 0
			}

			actual := getLakomReplicas(hibernated)
			Expect(*actual).To(BeEquivalentTo(expectedReplicas))
		},
		Entry("Awaken", false),
		Entry("Hibernated", true),
	)

	It("Should get labels", func() {
		labels := getLabels()

		Expect(labels).To(HaveLen(2))
		appName, appNameOK := labels["app.kubernetes.io/name"]
		Expect(appNameOK).To(BeTrue())
		Expect(appName).To(Equal("lakom"))

		appPartOf, appPartOfOK := labels["app.kubernetes.io/part-of"]
		Expect(appPartOfOK).To(BeTrue())
		Expect(appPartOf).To(Equal("shoot-lakom-service"))
	})

	DescribeTable("Should get the garden pod labels with a variant-specific instance label",
		func(virtualGarden bool) {
			labels := getGardenPodLabels(virtualGarden)
			expectedInstance := "extension-shoot-lakom-service-garden-runtime"
			if virtualGarden {
				expectedInstance = "extension-shoot-lakom-service-garden-virtual"
			}

			// The common labels must always be present ...
			Expect(labels).To(HaveKeyWithValue("app.kubernetes.io/name", "lakom"))
			Expect(labels).To(HaveKeyWithValue("app.kubernetes.io/part-of", "shoot-lakom-service"))
			// ... plus the variant-specific instance label used to give the runtime and
			// virtual garden deployments disjoint selectors.
			Expect(labels).To(HaveKeyWithValue("app.kubernetes.io/instance", expectedInstance))
			Expect(labels).To(HaveLen(3))
		},
		Entry("Runtime garden variant", false),
		Entry("Virtual garden variant", true),
	)

	It("Should give the runtime and virtual garden variants disjoint selectors", func() {
		Expect(getGardenPodLabels(false)).ToNot(Equal(getGardenPodLabels(true)))
	})

	DescribeTable("Should get the expected scope", func(configurableScope lakom.ScopeType, expected string) {
		Expect(getScope(lakom.ScopeType(configurableScope))).To(BeEquivalentTo(&expected))
	},
		Entry("Global default scope: KubeSystemManagedByGardener", lakom.ScopeType(""), "KubeSystemManagedByGardener"),
		Entry("Overwrite scope: Cluster", lakom.Cluster, "Cluster"),
		Entry("Overwrite scope: KubeSystem", lakom.KubeSystem, "KubeSystem"),
		Entry("Overwrite scope: KubeSystemManagedByGardener", lakom.KubeSystemManagedByGardener, "KubeSystemManagedByGardener"),
	)

	DescribeTable("Should get correct (cluster)rolebindings", func(scope lakom.ScopeType, dashboardEnabled bool, expectCRB bool, expectedBindingsCount int) {
		resources := getTargetClusterRBACObjects(scope, "sa-name", "kube-system", dashboardEnabled)

		Expect(resources[0]).To(BeAssignableToTypeOf(&rbacv1.ClusterRole{}))
		bindings := resources[1:]

		Expect(bindings).To(HaveLen(expectedBindingsCount))
		if expectCRB {
			Expect(bindings[0]).To(BeAssignableToTypeOf(&rbacv1.ClusterRoleBinding{}))
		} else {
			Expect(bindings[0]).To(BeAssignableToTypeOf(&rbacv1.RoleBinding{}))
			Expect(bindings[0].GetNamespace()).To(Equal("kube-system"))

			if expectedBindingsCount == 2 {
				Expect(bindings[1]).To(BeAssignableToTypeOf(&rbacv1.RoleBinding{}))
				Expect(bindings[1].GetNamespace()).To(Equal("kubernetes-dashboard"))
			}
		}
	},
		Entry("One ClusterRoleBinding only when scope is Cluster (dashboard disabled)", lakom.Cluster, false, true, 1),
		Entry("One ClusterRoleBinding only when scope is Cluster (dashboard enabled)", lakom.Cluster, true, true, 1),
		Entry("One RoleBinding when scope is KubeSystem (dashboard disabled)", lakom.KubeSystem, false, false, 1),
		Entry("Two RoleBindings when scope is KubeSystem (dashboard enabled)", lakom.KubeSystem, true, false, 2),
		Entry("One RoleBinding when scope is KubeSystemManagedByGardener (dashboard disabled)", lakom.KubeSystemManagedByGardener, false, false, 1),
		Entry("Two RoleBindings when scope is KubeSystemManagedByGardener (dashboard enabled)", lakom.KubeSystemManagedByGardener, true, false, 2),
	)

	Context("getWebhookResources", func() {
		const (
			shootNamespace                  = "garden-foo"
			extensionNamespace              = "shoot--foo--bar"
			scope                           = lakom.KubeSystemManagedByGardener
			dashboardEnabled                = false
			shootAccessServiceAccountName   = "extension-shoot-lakom-service-access"
			managedByGardenerObjectSelector = `
    matchExpressions:
    - key: resources.gardener.cloud/managed-by
      operator: In
      values:
      - gardener`
			emptyObjectSelector         = ` {}`
			kubeSystemNamespaceSelector = `
    matchExpressions:
    - key: kubernetes.io/metadata.name
      operator: In
      values:
      - kube-system`
			kubeSystemAndDashboardNamespaceSelector = `
    matchExpressions:
    - key: kubernetes.io/metadata.name
      operator: In
      values:
      - kube-system
      - kubernetes-dashboard`
			emptyNamespaceSelector = ` {}`
		)
		caBundle := []byte("caBundle")

		It("Should ensure the correct shoot resources are created", func() {
			objects := getWebhookObjects(shootWebhookOptions(scope, false, caBundle), shootWebhookRules, constants.ExtensionServiceName, extensionNamespace)
			objects = append(objects, getTargetClusterRBACObjects(scope, shootAccessServiceAccountName, "kube-system", false)...)
			resources := serializeShootObjects(objects)
			manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
			Expect(err).ToNot(HaveOccurred())

			Expect(manifests).To(ConsistOf(
				expectedSeedValidatingWebhook(caBundle, extensionNamespace, managedByGardenerObjectSelector, kubeSystemNamespaceSelector),
				expectedShootMutatingWebhook(caBundle, extensionNamespace, managedByGardenerObjectSelector, kubeSystemNamespaceSelector),
				expectedShootClusterRole(),
				expectedShootRoleBinding(shootAccessServiceAccountName, scope, "kube-system"),
			))

			By("Enable kubernetes dashboard addon")
			objects = getWebhookObjects(shootWebhookOptions(scope, true, caBundle), shootWebhookRules, constants.ExtensionServiceName, extensionNamespace)
			objects = append(objects, getTargetClusterRBACObjects(scope, shootAccessServiceAccountName, "kube-system", true)...)
			resources = serializeShootObjects(objects)
			manifests, err = test.ExtractManifestsFromManagedResourceData(resources)
			Expect(err).ToNot(HaveOccurred())

			Expect(manifests).To(ConsistOf(
				expectedSeedValidatingWebhook(caBundle, extensionNamespace, managedByGardenerObjectSelector, kubeSystemAndDashboardNamespaceSelector),
				expectedShootMutatingWebhook(caBundle, extensionNamespace, managedByGardenerObjectSelector, kubeSystemAndDashboardNamespaceSelector),
				expectedShootClusterRole(),
				expectedShootRoleBinding(shootAccessServiceAccountName, scope, "kube-system"),
				expectedShootRoleBinding(shootAccessServiceAccountName, scope, "kubernetes-dashboard"),
			))
		})

		DescribeTable("Should ensure the mutating webhook config is correctly set",
			func(ca []byte, ns string) {
				objects := getWebhookObjects(shootWebhookOptions(scope, dashboardEnabled, ca), shootWebhookRules, constants.ExtensionServiceName, ns)
				resources := serializeShootObjects(objects)
				manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
				Expect(err).ToNot(HaveOccurred())

				Expect(manifests).To(ContainElement(expectedShootMutatingWebhook(ca, ns, managedByGardenerObjectSelector, kubeSystemNamespaceSelector)))
			},
			Entry("Global CA bundle and namespace name", caBundle, extensionNamespace),
			Entry("Custom CA bundle and namespace name", []byte("anotherCABundle"), "different-namespace"),
		)

		DescribeTable("Should ensure the validating webhook config is correctly set",
			func(ca []byte, ns string) {
				objects := getWebhookObjects(shootWebhookOptions(scope, dashboardEnabled, ca), shootWebhookRules, constants.ExtensionServiceName, ns)
				resources := serializeShootObjects(objects)
				manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
				Expect(err).ToNot(HaveOccurred())

				Expect(manifests).To(ContainElement(expectedSeedValidatingWebhook(ca, ns, managedByGardenerObjectSelector, kubeSystemNamespaceSelector)))
			},
			Entry("Global CA bundle and namespace name", caBundle, extensionNamespace),
			Entry("Custom CA bundle and namespace name", []byte("anotherCABundle"), "different-namespace"),
		)

		DescribeTable("Should return an empty object selector for the webhooks when scope is KubeSystem",
			func(ca []byte, ns string) {
				objects := getWebhookObjects(shootWebhookOptions(lakom.KubeSystem, dashboardEnabled, ca), shootWebhookRules, constants.ExtensionServiceName, ns)
				resources := serializeShootObjects(objects)
				manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
				Expect(err).ToNot(HaveOccurred())

				Expect(manifests).To(ContainElements(
					expectedShootMutatingWebhook(ca, ns, emptyObjectSelector, kubeSystemNamespaceSelector),
					expectedSeedValidatingWebhook(ca, ns, emptyObjectSelector, kubeSystemNamespaceSelector),
				))
			},
			Entry("Global CA bundle and namespace name", caBundle, extensionNamespace),
			Entry("Custom CA bundle and namespace name", []byte("anotherCABundle"), "different-namespace"),
		)

		DescribeTable("Should ensure the rolebinding is correctly set",
			func(saName string, lakomScope lakom.ScopeType, bindingNamespace string) {
				objects := getTargetClusterRBACObjects(lakomScope, saName, "kube-system", dashboardEnabled)
				resources := serializeShootObjects(objects)
				manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
				Expect(err).ToNot(HaveOccurred())

				Expect(manifests).To(ContainElement(expectedShootRoleBinding(saName, lakomScope, bindingNamespace)))
			},
			Entry("ServiceAccount name: test, scope: KubeSystemManagedByGardener", "test", lakom.KubeSystemManagedByGardener, "kube-system"),
			Entry("ServiceAccount name: foo-bar, scope: KubeSystem", "foo-bar", lakom.KubeSystem, "kube-system"),
			Entry("ServiceAccount name: foo-bar, scope: Cluster", "foo-bar", lakom.Cluster, ""),
		)

		DescribeTable("Should return the correct object and namespace selectors based on scope",
			func(scope lakom.ScopeType, objectSelector, namespaceSelector string) {
				objects := getWebhookObjects(shootWebhookOptions(scope, dashboardEnabled, caBundle), shootWebhookRules, constants.ExtensionServiceName, extensionNamespace)
				resources := serializeShootObjects(objects)
				manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
				Expect(err).ToNot(HaveOccurred())

				Expect(manifests).To(ContainElements(
					expectedShootMutatingWebhook(caBundle, extensionNamespace, objectSelector, namespaceSelector),
					expectedSeedValidatingWebhook(caBundle, extensionNamespace, objectSelector, namespaceSelector),
				))
			},
			Entry("KubeSystemManagedByGardener scope", lakom.KubeSystemManagedByGardener, managedByGardenerObjectSelector, kubeSystemNamespaceSelector),
			Entry("KubeSystem scope", lakom.KubeSystem, emptyObjectSelector, kubeSystemNamespaceSelector),
			Entry("Cluster scope", lakom.Cluster, emptyObjectSelector, emptyNamespaceSelector),
		)
	})

	Context("webhookVariant constructors", func() {
		caBundle := []byte("caBundle")
		It("Should build a shoot webhook variant that is URL-based", func() {
			v := shootWebhookOptions(lakom.KubeSystemManagedByGardener, false, []byte("caBundle"))

			Expect(v.configName).To(Equal("gardener-extension-shoot-lakom-service-shoot"))
			Expect(v.useServiceClientConfig).To(BeFalse())
		})

		It("Should build a runtime webhook variant that is Service-based", func() {
			v := gardenRuntimeWebhookOptions(caBundle)

			Expect(v.configName).To(Equal("gardener-extension-shoot-lakom-service-runtime-garden"))
			// The runtime lakom runs in the same (runtime) cluster it validates, so it is reached
			// via a Service reference rather than a URL.
			Expect(v.useServiceClientConfig).To(BeTrue())
			Expect(v.objectSelector.MatchExpressions).To(BeEmpty())
			Expect(v.namespaceSelector.MatchExpressions).To(ContainElement(metav1.LabelSelectorRequirement{
				Key:      corev1.LabelMetadataName,
				Operator: metav1.LabelSelectorOpNotIn,
				Values:   []string{constants.LakomSystemNamespaceName, metav1.NamespaceSystem},
			}))
		})

		It("Should build a seed webhook variant that is Service-based", func() {
			v := seedWebhookOptions(caBundle)

			Expect(v.configName).To(Equal(constants.SeedWebhookConfigurationName))
			// The seed lakom runs in the same (seed) cluster it validates, so it is reached
			// via a Service reference rather than a URL.
			Expect(v.useServiceClientConfig).To(BeTrue())
			Expect(v.objectSelector.MatchExpressions).To(BeEmpty())
			Expect(v.namespaceSelector.MatchExpressions).To(ContainElement(metav1.LabelSelectorRequirement{
				Key:      corev1.LabelMetadataName,
				Operator: metav1.LabelSelectorOpNotIn,
				Values:   []string{metav1.NamespaceSystem},
			}))
		})
	})

	Context("getWebhookResources for the garden extension class", func() {
		caBundle := []byte("caBundle")

		It("Should create Service-based runtime garden webhook configs without any RBAC resources", func() {
			objects := getWebhookObjects(
				gardenRuntimeWebhookOptions(caBundle),
				gardenRuntimeWebhookRules,
				constants.GardenRuntimeExtensionServiceName,
				constants.LakomSystemNamespaceName,
			)
			resources := serializeSeedObjects(objects)
			manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
			Expect(err).ToNot(HaveOccurred())

			// The runtime variant has no resourceReaderSA, so only the two webhook configs are
			// rendered - no ClusterRole and no (Cluster)RoleBinding.
			Expect(manifests).To(ConsistOf(
				expectedRuntimeGardenMutatingWebhook(caBundle),
				expectedRuntimeGardenValidatingWebhook(caBundle),
			))
		})

		It("Should create URL-based virtual garden webhook configs targeting the virtual garden resources", func() {
			objects := getWebhookObjects(
				gardenVirtualWebhookOptions(caBundle),
				gardenVirtualWebhookRules,
				constants.GardenVirtualExtensionServiceName,
				"garden",
			)
			resources := serializeShootObjects(objects)
			manifests, err := test.ExtractManifestsFromManagedResourceData(resources)
			Expect(err).ToNot(HaveOccurred())

			Expect(manifests).To(ContainElements(
				expectedVirtualGardenMutatingWebhook(caBundle),
				expectedVirtualGardenValidatingWebhook(caBundle),
			))
		})
	})

	Context("getClientKeys", func() {
		const (
			resourceName             = "trusted-keys"
			resourceNoKeysName       = resourceName + "-no-keys"
			secretName               = "lakom-secret"
			prefixedSecretName       = v1beta1constants.ReferencedResourcesPrefix + secretName
			secretNoKeysName         = secretName + "-no-keys"
			prefixedSecretNoKeysName = v1beta1constants.ReferencedResourcesPrefix + secretNoKeysName
			namespace                = "shoot--local--local"
		)
		var (
			ctx        = context.TODO()
			fakeclient = fakeclient.NewFakeClient()
			secretData = []byte(`- name: test-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
- name: test-02
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyLVOS/TWANf6sZJPDzogodvDz8NT
    hjZVcW2ygAvImCAULGph2fqGkNUszl7ycJH/Dntw4wMLSbstUZomqPuIVQ==
    -----END PUBLIC KEY-----
`)
			resources    []gardencorev1beta1.NamedResourceReference
			data         map[string][]byte
			dataNoKeys   map[string][]byte
			secret       *corev1.Secret
			secretNoKeys *corev1.Secret
		)

		BeforeEach(func() {
			resources = []gardencorev1beta1.NamedResourceReference{
				{
					Name: resourceName,
					ResourceRef: autoscalingv1.CrossVersionObjectReference{
						Kind:       "Secret",
						Name:       secretName,
						APIVersion: "v1",
					},
				},
				{
					Name: resourceNoKeysName,
					ResourceRef: autoscalingv1.CrossVersionObjectReference{
						Kind:       "Secret",
						Name:       secretNoKeysName,
						APIVersion: "v1",
					},
				},
			}
		})

		data = make(map[string][]byte)
		dataNoKeys = make(map[string][]byte)
		data["keys"] = secretData
		// When resources are registered in the shoot spec,
		// they get copied by Gardener to the shoot namespace but
		// prefixed with some string to avoid collisions.
		// v1beta1constants.ReferencedResourcePrefix is the aforementioned prefix.
		//
		// More info can be found here: https://github.com/gardener/gardener/blob/master/docs/extensions/referenced-resources.md
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      prefixedSecretName,
				Namespace: namespace,
			},
			Data: data,
		}
		secretNoKeys = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      prefixedSecretNoKeysName,
				Namespace: namespace,
			},
			Data: dataNoKeys,
		}
		plainSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: namespace},
			Data:       data,
		}

		Expect(fakeclient.Create(ctx, secret)).ToNot(HaveOccurred())
		Expect(fakeclient.Create(ctx, secretNoKeys)).ToNot(HaveOccurred())
		Expect(fakeclient.Create(ctx, plainSecret)).ToNot(HaveOccurred())

		It("Should return the secret resolved by its prefixed name when fromRef is true", func() {
			result, err := getClientKeys(ctx, fakeclient, resources, resourceName, namespace, true)
			Expect(err).ToNot(HaveOccurred())
			Expect(result).To(Equal(secretData))
		})

		It("Should return the secret resolved by its plain name when fromRef is false", func() {
			result, err := getClientKeys(ctx, fakeclient, resources, resourceName, namespace, false)
			Expect(err).ToNot(HaveOccurred())
			Expect(result).To(Equal(secretData))
		})

		It("Should not resolve the prefixed secret when fromRef is false", func() {
			_, err := getClientKeys(ctx, fakeclient, resources, resourceNoKeysName, namespace, false)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to read secret " + secretNoKeysName + " for reference " + resourceNoKeysName))
			Expect(err.Error()).ToNot(ContainSubstring(prefixedSecretNoKeysName))
		})

		It("Should return an err if the resource is not found", func() {
			_, err := getClientKeys(ctx, fakeclient, resources[0:0], resourceName, namespace, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to find referenced resource with name " + resourceName))
		})

		It("Should return an err if the resource list is nil", func() {
			_, err := getClientKeys(ctx, fakeclient, nil, resourceName, namespace, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to find referenced resource with name " + resourceName))
		})

		It("Should return an err if the reference is found but the resource with the given name is not found", func() {
			wrongName := "non-existent"
			prefixedWrongName := v1beta1constants.ReferencedResourcesPrefix + wrongName
			resources[0].ResourceRef.Name = wrongName

			_, err := getClientKeys(ctx, fakeclient, resources, resourceName, namespace, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to read referenced secret " + prefixedWrongName + " for reference " + resourceName))
		})

		It("Should return an err if the reference is found, but its kind is not 'Secret'", func() {
			resources[0].ResourceRef.Kind = "ConfigMap"

			_, err := getClientKeys(ctx, fakeclient, resources, resourceName, namespace, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("references resource with name " + resourceName + " is not of kind 'Secret'"))
		})

		It("Should return an err if the Secret does not contains a 'keys' key in its data", func() {
			_, err := getClientKeys(ctx, fakeclient, resources, resourceNoKeysName, namespace, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("secret " + namespace + "/" + prefixedSecretNoKeysName + " is missing data key 'keys'"))
		})
	})

	Context("prepareAdmissionConfig trusted keys resolution", func() {
		const (
			namespace    = "garden"
			resourceName = "trusted-keys"
			secretName   = "lakom-secret"
		)

		var (
			ctx          = context.TODO()
			a            *actuator
			newExtension func(trustedKeysResourceName *string) *extensionsv1alpha1.Extension
			secretData   = []byte(`- name: client-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
`)
		)

		BeforeEach(func() {
			scheme := runtime.NewScheme()
			Expect(lakom.AddToScheme(scheme)).ToNot(HaveOccurred())
			Expect(lakomv1alpha1.AddToScheme(scheme)).ToNot(HaveOccurred())

			codecs := serializer.NewCodecFactory(scheme)
			ser := jsonserializer.NewSerializerWithOptions(jsonserializer.DefaultMetaFactory, scheme, scheme, jsonserializer.SerializerOptions{})
			versions := schema.GroupVersions([]schema.GroupVersion{lakomv1alpha1.SchemeGroupVersion})
			encoder := codecs.CodecForVersions(ser, ser, versions, versions)
			// newExtension builds an Extension whose providerConfig optionally sets trustedKeysResourceName,
			// encoding the typed LakomConfig through the scheme (as upstream tests do via runtime.Encode).
			newExtension = func(trustedKeysResourceName *string) *extensionsv1alpha1.Extension {
				cfg := &lakomv1alpha1.LakomConfig{
					Scope:                   ptr.To(lakom.KubeSystemManagedByGardener),
					TrustedKeysResourceName: trustedKeysResourceName,
				}
				raw, err := runtime.Encode(encoder, cfg)
				Expect(err).ToNot(HaveOccurred())
				return &extensionsv1alpha1.Extension{
					ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shoot-lakom-service"},
					Spec: extensionsv1alpha1.ExtensionSpec{
						DefaultSpec: extensionsv1alpha1.DefaultSpec{
							ProviderConfig: &runtime.RawExtension{Raw: raw},
						},
					},
				}
			}

			a = &actuator{
				client:  fakeclient.NewClientBuilder().Build(),
				decoder: serializer.NewCodecFactory(scheme, serializer.EnableStrict).UniversalDecoder(),
				serviceConfig: config.Configuration{
					CosignPublicKeys: &runtime.RawExtension{Raw: []byte(`{"publicKeys":[]}`)},
				},
			}
		})

		It("Should not resolve keys when trustedKeysResourceName is unset", func() {
			clusterCtx := &clusterContext{namespace: namespace}
			// nil resource list is fine here: no trusted keys requested.
			Expect(a.prepareAdmissionConfig(ctx, newExtension(nil), clusterCtx, nil, true)).ToNot(HaveOccurred())
		})

		It("Should return an err when trustedKeysResourceName is set but the resource list is empty", func() {
			clusterCtx := &clusterContext{namespace: namespace}
			err := a.prepareAdmissionConfig(ctx, newExtension(ptr.To(resourceName)), clusterCtx, nil, true)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to find referenced resource with name " + resourceName))
		})

		It("Should resolve the keys when trustedKeysResourceName is set and the resource exists", func() {
			resources := []gardencorev1beta1.NamedResourceReference{{
				Name: resourceName,
				ResourceRef: autoscalingv1.CrossVersionObjectReference{
					Kind: "Secret", Name: secretName, APIVersion: "v1",
				},
			}}
			Expect(a.client.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: v1beta1constants.ReferencedResourcesPrefix + secretName},
				Data:       map[string][]byte{"keys": secretData},
			})).ToNot(HaveOccurred())

			clusterCtx := &clusterContext{namespace: namespace}
			Expect(a.prepareAdmissionConfig(ctx, newExtension(ptr.To(resourceName)), clusterCtx, resources, true)).ToNot(HaveOccurred())
			Expect(string(clusterCtx.lakomPublicKeysConfig)).To(ContainSubstring("client-01"))
		})
	})

	Context("getSeedResources", func() {
		const (
			namespace                     = "shoot--for--bar"
			genericKubeconfigName         = "generic-kubeconfig"
			shootAccessServiceAccountName = "extension-shoot-lakom-service"
			serverTLSSecretName           = "shoot-lakom-service-tls" //#nosec G101 -- this is false positive
			image                         = "europe-docker.pkg.dev/gardener-project/releases/gardener/extensions/lakom:v0.0.0"
			lakomConfigConfigMapName      = "extension-shoot-lakom-service-lakom-config-5ccba116"
		)

		var (
			replicas    int32
			lakomConfig string
		)

		BeforeEach(func() {
			replicas = int32(3)

			lakomConfig = `publicKeys:
- name: test-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
- name: test-02
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyLVOS/TWANf6sZJPDzogodvDz8NT
    hjZVcW2ygAvImCAULGph2fqGkNUszl7ycJH/Dntw4wMLSbstUZomqPuIVQ==
    -----END PUBLIC KEY-----
`
		})

		DescribeTable("Should ensure resources are correctly created",
			func(useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries bool) {
				ctx := &clusterContext{
					namespace:                   namespace,
					genericTokenKubeconfigName:  genericKubeconfigName,
					lakomPublicKeysConfig:       []byte(lakomConfig),
					image:                       image,
					topologyAwareRoutingEnabled: true,
					kubernetesVersion:           "v1.34.0",
					generatedSecrets: map[string]*corev1.Secret{
						constants.WebhookTLSSecretName: {ObjectMeta: metav1.ObjectMeta{Name: serverTLSSecretName}},
					},
				}
				objects, err := getShootRuntimeObjects(
					ctx,
					&replicas,
					constants.ExtensionServiceName,
					shootAccessServiceAccountName,
					serverTLSSecretName,
					useOnlyImagePullSecrets,
					allowUntrustedImages,
					allowInsecureRegistries,
				)
				Expect(err).ToNot(HaveOccurred())
				resources := serializeSeedObjects(objects)
				Expect(resources).To(HaveKey("data.yaml.br"))
				compressedData := resources["data.yaml.br"]
				data, err := test.BrotliDecompression(compressedData)
				Expect(err).ToNot(HaveOccurred())

				manifests := strings.Split(string(data), "\n---\n") // Just '---\n' does not work because of the header/footer in the public keys that match the same manifest separator
				Expect(manifests).To(HaveLen(9))

				for i := range manifests { // Re-add the trailing '\n' removed during the split from the separator above
					if i < len(manifests)-1 {
						manifests[i] += "\n"
					}
				}

				Expect(manifests).To(ConsistOf(
					expectedSeedDeployment(replicas, namespace, genericKubeconfigName, shootAccessServiceAccountName, image, lakomConfigConfigMapName, serverTLSSecretName, strconv.FormatBool(useOnlyImagePullSecrets), strconv.FormatBool(allowUntrustedImages), strconv.FormatBool(allowInsecureRegistries)),
					expectedSeedPDB(namespace),
					expectedSeedConfigMapLakomConfig(namespace, lakomConfigConfigMapName, lakomConfig),
					expectedSeedService(namespace),
					expectedSeedServiceAccount(namespace, shootAccessServiceAccountName),
					expectedSeedVPA(namespace),
					expectedSeedServiceMonitor(namespace),
					expectedPrometheusRule("shoot", constants.ExtensionServiceName, namespace, true),
					expectedDashboardConfigMap(constants.ExtensionServiceName, namespace, "shoot", true),
				))
			},
			Entry("Default config", false, false, false),
			Entry("Use only image pull secrets", true, false, false),
			Entry("Allow untrusted images", false, true, false),
			Entry("Allow insecure registries", false, false, true),
		)
	})

	Context("getGardenVirtualResources", func() {
		const (
			namespace                = "garden"
			genericKubeconfigName    = "generic-kubeconfig"
			gardenAccessSecretName   = "garden-access-sa"
			serverTLSSecretName      = "shoot-lakom-service-tls" //#nosec G101 -- this is false positive
			image                    = "europe-docker.pkg.dev/gardener-project/releases/gardener/extensions/lakom:v0.0.0"
			lakomConfigConfigMapName = "extension-shoot-lakom-service-garden-virtual-lakom-config-5ccba116"
		)

		var (
			replicas    int32
			lakomConfig string
		)

		BeforeEach(func() {
			replicas = 3

			lakomConfig = `publicKeys:
- name: test-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
- name: test-02
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyLVOS/TWANf6sZJPDzogodvDz8NT
    hjZVcW2ygAvImCAULGph2fqGkNUszl7ycJH/Dntw4wMLSbstUZomqPuIVQ==
    -----END PUBLIC KEY-----
`
		})

		DescribeTable("Should ensure resources are correctly created",
			func(useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries bool) {
				ctx := &clusterContext{
					namespace:                   namespace,
					genericTokenKubeconfigName:  genericKubeconfigName,
					lakomPublicKeysConfig:       []byte(lakomConfig),
					image:                       image,
					topologyAwareRoutingEnabled: true,
					kubernetesVersion:           "v1.34.0",
					generatedSecrets: map[string]*corev1.Secret{
						constants.GardenVirtualWebhookTLSSecretName: {ObjectMeta: metav1.ObjectMeta{Name: serverTLSSecretName}},
					},
				}
				objects, err := getGardenVirtualObjects(
					ctx,
					&replicas,
					gardenAccessSecretName,
					useOnlyImagePullSecrets,
					allowUntrustedImages,
					allowInsecureRegistries,
				)
				Expect(err).ToNot(HaveOccurred())
				resources := serializeSeedObjects(objects)
				Expect(resources).To(HaveKey("data.yaml.br"))
				compressedData := resources["data.yaml.br"]
				data, err := test.BrotliDecompression(compressedData)
				Expect(err).ToNot(HaveOccurred())

				manifests := strings.Split(string(data), "\n---\n") // Just '---\n' does not work because of the header/footer in the public keys that match the same manifest separator
				Expect(manifests).To(HaveLen(8))

				for i := range manifests { // Re-add the trailing '\n' removed during the split from the separator above
					if i < len(manifests)-1 {
						manifests[i] += "\n"
					}
				}

				Expect(manifests).To(ConsistOf(
					expectedGardenVirtualDeployment(replicas, genericKubeconfigName, gardenAccessSecretName, image, lakomConfigConfigMapName, serverTLSSecretName, strconv.FormatBool(useOnlyImagePullSecrets), strconv.FormatBool(allowUntrustedImages), strconv.FormatBool(allowInsecureRegistries)),
					expectedGardenVirtualPDB(),
					expectedSeedConfigMapLakomConfig(namespace, lakomConfigConfigMapName, lakomConfig),
					expectedGardenVirtualService(),
					expectedGardenVirtualServiceAccount(),
					expectedGardenVirtualVPA(),
					expectedGardenVirtualServiceMonitor(),
					expectedPrometheusRule("garden", constants.GardenVirtualExtensionServiceName, namespace, false),
				))
			},
			Entry("Default config", false, false, false),
			Entry("Use only image pull secrets", true, false, false),
			Entry("Allow untrusted images", false, true, false),
			Entry("Allow insecure registries", false, false, true),
		)
	})

	Context("getGardenRuntimeResources", func() {
		const (
			namespace                = "lakom-system"
			serverTLSSecretName      = "shoot-lakom-service-tls" //#nosec G101 -- this is false positive
			image                    = "europe-docker.pkg.dev/gardener-project/releases/gardener/extensions/lakom:v0.0.0"
			lakomConfigConfigMapName = "extension-shoot-lakom-service-garden-runtime-lakom-config-5ccba116"
		)

		var (
			replicas    int32
			lakomConfig string
		)

		BeforeEach(func() {
			replicas = int32(3)

			lakomConfig = `publicKeys:
- name: test-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
- name: test-02
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyLVOS/TWANf6sZJPDzogodvDz8NT
    hjZVcW2ygAvImCAULGph2fqGkNUszl7ycJH/Dntw4wMLSbstUZomqPuIVQ==
    -----END PUBLIC KEY-----
`
		})

		DescribeTable("Should ensure resources are correctly created",
			func(useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries bool) {
				ctx := &clusterContext{
					lakomPublicKeysConfig:       []byte(lakomConfig),
					image:                       image,
					topologyAwareRoutingEnabled: true,
					kubernetesVersion:           "v1.34.0",
				}
				objects, err := getGardenRuntimeObjects(
					ctx,
					&replicas,
					serverTLSSecretName,
					useOnlyImagePullSecrets,
					allowUntrustedImages,
					allowInsecureRegistries,
				)
				Expect(err).ToNot(HaveOccurred())
				objects = append(objects, getInClusterRBACObjects(constants.GardenRuntimeExtensionServiceName, constants.LakomSystemNamespaceName)...)
				resources := serializeSeedObjects(objects)
				Expect(resources).To(HaveKey("data.yaml.br"))
				compressedData := resources["data.yaml.br"]
				data, err := test.BrotliDecompression(compressedData)
				Expect(err).ToNot(HaveOccurred())

				manifests := strings.Split(string(data), "\n---\n") // Just '---\n' does not work because of the header/footer in the public keys that match the same manifest separator
				Expect(manifests).To(HaveLen(11))

				for i := range manifests { // Re-add the trailing '\n' removed during the split from the separator above
					if i < len(manifests)-1 {
						manifests[i] += "\n"
					}
				}

				Expect(manifests).To(ConsistOf(
					expectedGardenRuntimeDeployment(replicas, image, lakomConfigConfigMapName, serverTLSSecretName, strconv.FormatBool(useOnlyImagePullSecrets), strconv.FormatBool(allowUntrustedImages), strconv.FormatBool(allowInsecureRegistries)),
					expectedGardenRuntimePDB(),
					expectedSeedConfigMapLakomConfig(namespace, lakomConfigConfigMapName, lakomConfig),
					expectedGardenRuntimeService(),
					expectedGardenRuntimeServiceAccount(),
					expectedGardenRuntimeClusterRole(),
					expectedGardenRuntimeClusterRoleBinding(),
					expectedGardenRuntimeVPA(),
					expectedGardenRuntimeServiceMonitor(),
					expectedPrometheusRule("garden", constants.GardenRuntimeExtensionServiceName, namespace, true),
					expectedDashboardConfigMap(constants.GardenRuntimeExtensionServiceName, "garden", "garden", true),
				))
			},
			Entry("Default config", false, false, false),
			Entry("Use only image pull secrets", true, false, false),
			Entry("Allow untrusted images", false, true, false),
			Entry("Allow insecure registries", false, false, true),
		)
	})

	Context("getSeedRuntimeResources", func() {
		const (
			namespace                = "kube-system"
			serverTLSSecretName      = "shoot-lakom-service-tls" //#nosec G101 -- this is false positive
			image                    = "europe-docker.pkg.dev/gardener-project/releases/gardener/extensions/lakom:v0.0.0"
			lakomConfigConfigMapName = "extension-shoot-lakom-service-seed-lakom-config-5ccba116"
		)

		var (
			replicas    int32
			lakomConfig string
		)

		BeforeEach(func() {
			replicas = int32(3)

			lakomConfig = `publicKeys:
- name: test-01
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5WIqxApep8Q53M5zrd0Hhuk03tCn
    On/cxJW6vXn3mvlqgyc4MO/ZXb5EputelfyP5n1NYWWcomeQTDG/E3EbdQ==
    -----END PUBLIC KEY-----
- name: test-02
  algorithm: RSASSA-PKCS1-v1_5-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyLVOS/TWANf6sZJPDzogodvDz8NT
    hjZVcW2ygAvImCAULGph2fqGkNUszl7ycJH/Dntw4wMLSbstUZomqPuIVQ==
    -----END PUBLIC KEY-----
`
		})

		DescribeTable("Should ensure resources are correctly created",
			func(useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries bool) {
				ctx := &clusterContext{
					lakomPublicKeysConfig:       []byte(lakomConfig),
					image:                       image,
					topologyAwareRoutingEnabled: true,
					kubernetesVersion:           "v1.34.0",
				}
				objects, err := getSeedRuntimeObjects(
					ctx,
					&replicas,
					serverTLSSecretName,
					useOnlyImagePullSecrets,
					allowUntrustedImages,
					allowInsecureRegistries,
				)
				Expect(err).ToNot(HaveOccurred())
				objects = append(objects, getInClusterRBACObjects(constants.SeedExtensionServiceName, metav1.NamespaceSystem)...)
				resources := serializeSeedObjects(objects)
				Expect(resources).To(HaveKey("data.yaml.br"))
				compressedData := resources["data.yaml.br"]
				data, err := test.BrotliDecompression(compressedData)
				Expect(err).ToNot(HaveOccurred())

				manifests := strings.Split(string(data), "\n---\n") // Just '---\n' does not work because of the header/footer in the public keys that match the same manifest separator
				Expect(manifests).To(HaveLen(12))

				for i := range manifests { // Re-add the trailing '\n' removed during the split from the separator above
					if i < len(manifests)-1 {
						manifests[i] += "\n"
					}
				}

				Expect(manifests).To(ConsistOf(
					expectedSeedRuntimeDeployment(replicas, image, lakomConfigConfigMapName, serverTLSSecretName, strconv.FormatBool(useOnlyImagePullSecrets), strconv.FormatBool(allowUntrustedImages), strconv.FormatBool(allowInsecureRegistries)),
					expectedSeedRuntimePDB(),
					expectedSeedConfigMapLakomConfig(namespace, lakomConfigConfigMapName, lakomConfig),
					expectedSeedRuntimeService(),
					expectedSeedRuntimeServiceAccount(),
					expectedSeedRuntimeClusterRole(),
					expectedSeedRuntimeClusterRoleBinding(),
					expectedSeedRuntimeVPA(),
					expectedSeedRuntimeServiceMonitor(),
					expectedPrometheusRule("seed", constants.SeedExtensionServiceName, namespace, false),
					expectedSeedRuntimeScrapeEgressNetworkPolicy(),
					expectedDashboardConfigMap(constants.SeedExtensionServiceName, "garden", "seed", false),
				))
			},
			Entry("Default config", false, false, false),
			Entry("Use only image pull secrets", true, false, false),
			Entry("Allow untrusted images", false, true, false),
			Entry("Allow insecure registries", false, false, true),
		)
	})

	Context("merged garden seed ManagedResource", func() {
		const (
			namespace           = "garden"
			serverTLSSecretName = "shoot-lakom-service-tls" //#nosec G101 -- this is false positive
			image               = "europe-docker.pkg.dev/gardener-project/releases/gardener/extensions/lakom:v0.0.0"
		)

		var (
			replicas   = int32(3)
			clusterCtx *clusterContext
		)

		BeforeEach(func() {
			clusterCtx = &clusterContext{ //#nosec G101 -- this is a false positive
				namespace:                   namespace,
				genericTokenKubeconfigName:  "generic-kubeconfig",
				lakomPublicKeysConfig:       []byte("publicKeys: []"),
				image:                       image,
				topologyAwareRoutingEnabled: true,
				kubernetesVersion:           "v1.34.0",
				caBundle:                    []byte("caBundle"),
				generatedSecrets: map[string]*corev1.Secret{
					constants.GardenVirtualWebhookTLSSecretName: {ObjectMeta: metav1.ObjectMeta{Name: serverTLSSecretName}},
				},
			}
		})

		It("Should merge the three seed-scheme bundles into one collision-free ManagedResource", func() {
			runtime, err := getGardenRuntimeObjects(clusterCtx, &replicas, serverTLSSecretName, false, false, false)
			Expect(err).ToNot(HaveOccurred())
			runtime = append(runtime, getInClusterRBACObjects(constants.GardenRuntimeExtensionServiceName, constants.LakomSystemNamespaceName)...)
			virtual, err := getGardenVirtualObjects(clusterCtx, &replicas, "garden-access-sa", false, false, false)
			Expect(err).ToNot(HaveOccurred())
			virtual = append(virtual, getTargetClusterRBACObjects("", "garden-access-sa", "kube-system", false)...)
			runtimeWebhook := getWebhookObjects(
				gardenRuntimeWebhookOptions(clusterCtx.caBundle),
				gardenRuntimeWebhookRules,
				constants.GardenRuntimeExtensionServiceName,
				constants.LakomSystemNamespaceName,
			)

			seedObjects := slices.Concat(runtime, virtual, runtimeWebhook)

			// The registry keys every object by its scheme-resolved GVK, namespace and name and
			// rejects duplicates with a "duplicate filename" error. A successful serialization of the
			// full merged set therefore proves there is no collision between the three bundles (e.g.
			// the runtime workload and virtual workload use distinct service names, and the runtime
			// ClusterRole/ClusterRoleBinding share a name but differ by kind).
			data, err := managedresources.NewRegistry(kubernetes.SeedScheme, kubernetes.SeedCodec, kubernetes.SeedSerializer).AddAllAndSerialize(seedObjects...)
			Expect(err).ToNot(HaveOccurred())
			Expect(data).To(HaveKey("data.yaml.br"))

			// Sanity check: the merged bundle carries every object from all three source bundles.
			Expect(seedObjects).To(HaveLen(len(runtime) + len(virtual) + len(runtimeWebhook)))
		})
	})
})

func serializeSeedObjects(objs []client.Object) map[string][]byte {
	GinkgoHelper()
	data, err := managedresources.NewRegistry(kubernetes.SeedScheme, kubernetes.SeedCodec, kubernetes.SeedSerializer).AddAllAndSerialize(objs...)
	Expect(err).ToNot(HaveOccurred())
	return data
}

func serializeShootObjects(objs []client.Object) map[string][]byte {
	GinkgoHelper()
	data, err := managedresources.NewRegistry(kubernetes.ShootScheme, kubernetes.ShootCodec, kubernetes.ShootSerializer).AddAllAndSerialize(objs...)
	Expect(err).ToNot(HaveOccurred())
	return data
}

func expectedShootMutatingWebhook(caBundle []byte, namespace string, objectSelector string, namespaceSelector string) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-shoot
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    url: https://extension-shoot-lakom-service.` + namespace + `/lakom/resolve-tag-to-digest
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: resolve-tag.lakom.service.extensions.gardener.cloud
  namespaceSelector:` + namespaceSelector + `
  objectSelector:` + objectSelector + `
  rules:
  - apiGroups:
    - ""
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - pods
    - pods/ephemeralcontainers
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedSeedValidatingWebhook(caBundle []byte, namespace string, objectSelector string, namespaceSelector string) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-shoot
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    url: https://extension-shoot-lakom-service.` + namespace + `/lakom/verify-cosign-signature
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: verify-signature.lakom.service.extensions.gardener.cloud
  namespaceSelector:` + namespaceSelector + `
  objectSelector:` + objectSelector + `
  rules:
  - apiGroups:
    - ""
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - pods
    - pods/ephemeralcontainers
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedRuntimeGardenMutatingWebhook(caBundle []byte) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-runtime-garden
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    service:
      name: extension-shoot-lakom-service-garden-runtime
      namespace: lakom-system
      path: /lakom/resolve-tag-to-digest
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: resolve-tag.lakom.service.extensions.gardener.cloud
  namespaceSelector:
    matchExpressions:
    - key: kubernetes.io/metadata.name
      operator: NotIn
      values:
      - lakom-system
      - kube-system
  objectSelector: {}
  rules:
  - apiGroups:
    - ""
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - pods
    - pods/ephemeralcontainers
  - apiGroups:
    - operator.gardener.cloud
    apiVersions:
    - v1alpha1
    operations:
    - CREATE
    - UPDATE
    resources:
    - extensions
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedRuntimeGardenValidatingWebhook(caBundle []byte) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-runtime-garden
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    service:
      name: extension-shoot-lakom-service-garden-runtime
      namespace: lakom-system
      path: /lakom/verify-cosign-signature
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: verify-signature.lakom.service.extensions.gardener.cloud
  namespaceSelector:
    matchExpressions:
    - key: kubernetes.io/metadata.name
      operator: NotIn
      values:
      - lakom-system
      - kube-system
  objectSelector: {}
  rules:
  - apiGroups:
    - ""
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - pods
    - pods/ephemeralcontainers
  - apiGroups:
    - operator.gardener.cloud
    apiVersions:
    - v1alpha1
    operations:
    - CREATE
    - UPDATE
    resources:
    - extensions
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedVirtualGardenMutatingWebhook(caBundle []byte) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-virtual-garden
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    url: https://extension-shoot-lakom-service-garden-virtual.garden/lakom/resolve-tag-to-digest
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: resolve-tag.lakom.service.extensions.gardener.cloud
  namespaceSelector: {}
  objectSelector: {}
  rules:
  - apiGroups:
    - core.gardener.cloud
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - controllerdeployments
  - apiGroups:
    - seedmanagement.gardener.cloud
    apiVersions:
    - v1alpha1
    operations:
    - CREATE
    - UPDATE
    resources:
    - gardenlets
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedVirtualGardenValidatingWebhook(caBundle []byte) string {
	caBundleEncoded := b64.StdEncoding.EncodeToString(caBundle)

	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    remediation.webhook.shoot.gardener.cloud/exclude: "true"
  name: gardener-extension-shoot-lakom-service-virtual-garden
webhooks:
- admissionReviewVersions:
  - v1
  clientConfig:
    caBundle: ` + caBundleEncoded + `
    url: https://extension-shoot-lakom-service-garden-virtual.garden/lakom/verify-cosign-signature
  failurePolicy: Fail
  matchPolicy: Equivalent
  name: verify-signature.lakom.service.extensions.gardener.cloud
  namespaceSelector: {}
  objectSelector: {}
  rules:
  - apiGroups:
    - core.gardener.cloud
    apiVersions:
    - v1
    operations:
    - CREATE
    - UPDATE
    resources:
    - controllerdeployments
  - apiGroups:
    - seedmanagement.gardener.cloud
    apiVersions:
    - v1alpha1
    operations:
    - CREATE
    - UPDATE
    resources:
    - gardenlets
  sideEffects: None
  timeoutSeconds: 25
`
}

func expectedShootClusterRole() string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: gardener-extension-shoot-lakom-service-resource-reader
rules:
- apiGroups:
  - ""
  resources:
  - secrets
  verbs:
  - get
`
}

func expectedShootRoleBinding(saName string, lakomScope lakom.ScopeType, namespace string) string {
	if lakomScope == lakom.Cluster {
		return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  annotations:
    resources.gardener.cloud/delete-on-invalid-update: "true"
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: gardener-extension-shoot-lakom-service-resource-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: gardener-extension-shoot-lakom-service-resource-reader
subjects:
- kind: ServiceAccount
  name: ` + saName + `
  namespace: kube-system
`
	}

	return `apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  annotations:
    resources.gardener.cloud/delete-on-invalid-update: "true"
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: gardener-extension-shoot-lakom-service-resource-reader
  namespace: ` + namespace + `
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: gardener-extension-shoot-lakom-service-resource-reader
subjects:
- kind: ServiceAccount
  name: ` + saName + `
  namespace: kube-system
`
}

func expectedSeedServiceMonitor(namespace string) string {
	return `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  labels:
    prometheus: shoot
  name: shoot-extension-shoot-lakom-service
  namespace: ` + namespace + `
spec:
  endpoints:
  - metricRelabelings:
    - action: keep
      regex: ^(lakom_.*|controller_runtime_webhook_.*)$
      sourceLabels:
      - __name__
    port: metrics
  namespaceSelector: {}
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
`
}

func expectedPrometheusRule(prometheusInstance, serviceName, namespace string, includeAPIServerAlerts bool) string {
	apiServerAlert := ""
	if includeAPIServerAlerts {
		apiServerAlert = `    - alert: LakomWebhookCallErrors
      annotations:
        description: The kube-apiserver has been failing to call the lakom admission
          webhook (error_type=calling_webhook_error) for the last 10 minutes. As the
          webhook failure policy is Fail, affected pod admissions are being blocked.
        summary: The API server cannot call the lakom webhook
      expr: sum(rate(apiserver_admission_webhook_rejection_count{name=~".*lakom\\.service\\.extensions\\.gardener\\.cloud",error_type="calling_webhook_error"}[10m]))
        by (name) > 0
      for: 10m
      labels:
        service: lakom
        severity: warning
`
	}
	return `apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  labels:
    prometheus: ` + prometheusInstance + `
  name: ` + prometheusInstance + `-` + serviceName + `
  namespace: ` + namespace + `
spec:
  groups:
  - name: lakom.rules
    rules:
    - alert: LakomHighSignatureVerificationErrorRate
      annotations:
        description: The lakom image signature verification error rate is above 5%
          for the last 10 minutes. Image admission might be failing.
        summary: Lakom has a high image signature verification error rate
      expr: sum(rate(lakom_admission_controller_image_signature_check_errors_total{job="` + serviceName + `"}[10m]))
        / ((sum(rate(lakom_admission_controller_image_signature_check_total{job="` + serviceName + `"}[10m]))
        or vector(0)) + sum(rate(lakom_admission_controller_image_signature_check_errors_total{job="` + serviceName + `"}[10m])))
        > 0.05
      for: 10m
      labels:
        service: lakom
        severity: warning
    - alert: LakomHighTagResolutionErrorRate
      annotations:
        description: The lakom image tag-to-digest resolution error rate is above
          5% for the last 10 minutes. Image admission might be failing.
        summary: Lakom has a high tag resolution error rate
      expr: sum(rate(lakom_admission_controller_resolved_tags_errors_total{job="` + serviceName + `"}[10m]))
        / ((sum(rate(lakom_admission_controller_resolved_tags_total{job="` + serviceName + `"}[10m]))
        or vector(0)) + sum(rate(lakom_admission_controller_resolved_tags_errors_total{job="` + serviceName + `"}[10m])))
        > 0.05
      for: 10m
      labels:
        service: lakom
        severity: warning
    - alert: LakomDown
      annotations:
        description: No lakom instance has been reachable by Prometheus for the last
          10 minutes. The lakom admission controller might be down or not scraped.
        summary: Lakom is down
      expr: sum(up{job="` + serviceName + `"}) == 0 or absent(up{job="` + serviceName + `"})
      for: 10m
      labels:
        service: lakom
        severity: warning
` + apiServerAlert
}

func expectedDashboardConfigMap(serviceName, namespace, dashboardType string, includeAPIServerPanels bool) string {
	datasource := "prometheus-" + dashboardType
	if dashboardType == "shoot" {
		datasource = "prometheus"
	}
	dashboardJSON := lakomDashboard(dashboardUID(dashboardType), dashboardTitle(dashboardType), datasource, includeAPIServerPanels)
	indented := "    " + strings.ReplaceAll(strings.TrimRight(dashboardJSON, "\n"), "\n", "\n    ")
	return `apiVersion: v1
data:
  lakom-dashboard.json: |
` + indented + `
kind: ConfigMap
metadata:
  labels:
    component: lakom
    dashboard.monitoring.gardener.cloud/` + dashboardType + `: "true"
  name: ` + serviceName + `-dashboards
  namespace: ` + namespace + `
`
}

func expectedSeedDeployment(replicas int32, namespace, genericKubeconfigSecretName, shootAccessSecretName, image, lakomConfigConfigMapName, serverTLSSecretName, useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries string) string {
	var (
		genericKubeconfigSecretNameAnnotationKey = references.AnnotationKey("secret", genericKubeconfigSecretName)
		shootAccessSecretNameAnnotationKey       = references.AnnotationKey("secret", shootAccessSecretName)
		serverTLSSecretNameAnnotationKey         = references.AnnotationKey("secret", serverTLSSecretName)
		lakomConfigConfigMapNameAnnotationKey    = references.AnnotationKey("configmap", lakomConfigConfigMapName)

		annotations = []string{
			lakomConfigConfigMapNameAnnotationKey + ": " + lakomConfigConfigMapName,
			genericKubeconfigSecretNameAnnotationKey + ": " + genericKubeconfigSecretName,
			shootAccessSecretNameAnnotationKey + ": " + shootAccessSecretName,
			serverTLSSecretNameAnnotationKey + ": " + serverTLSSecretName,
		}
	)

	return `apiVersion: apps/v1
kind: Deployment
metadata:
  annotations:
    ` + strings.Join(annotations, "\n    ") + `
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    high-availability-config.resources.gardener.cloud/type: server
  name: extension-shoot-lakom-service
  namespace: ` + namespace + `
spec:
  replicas: ` + fmt.Sprintf("%d", replicas) + `
  revisionHistoryLimit: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  strategy:
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
    type: RollingUpdate
  template:
    metadata:
      annotations:
        ` + strings.Join(annotations, "\n        ") + `
      labels:
        app.kubernetes.io/name: lakom
        app.kubernetes.io/part-of: shoot-lakom-service
        networking.gardener.cloud/to-blocked-cidrs: allowed
        networking.gardener.cloud/to-dns: allowed
        networking.gardener.cloud/to-private-networks: allowed
        networking.gardener.cloud/to-public-networks: allowed
        networking.resources.gardener.cloud/to-kube-apiserver-tcp-443: allowed
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
          - podAffinityTerm:
              labelSelector:
                matchLabels:
                  app.kubernetes.io/name: lakom
                  app.kubernetes.io/part-of: shoot-lakom-service
              topologyKey: kubernetes.io/hostname
            weight: 100
      automountServiceAccountToken: false
      containers:
      - args:
        - --cache-ttl=10m0s
        - --cache-refresh-interval=30s
        - --lakom-config-path=/etc/lakom/config/config.yaml
        - --tls-cert-dir=/etc/lakom/tls
        - --health-bind-address=:8081
        - --metrics-bind-address=:8080
        - --port=10250
        - --use-only-image-pull-secrets=` + useOnlyImagePullSecrets + `
        - --insecure-allow-untrusted-images=` + allowUntrustedImages + `
        - --insecure-allow-insecure-registries=` + allowInsecureRegistries + `
        - --kubeconfig=/var/run/secrets/gardener.cloud/shoot/generic-kubeconfig/kubeconfig
        image: ` + image + `
        imagePullPolicy: IfNotPresent
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 10
        name: lakom
        ports:
        - containerPort: 10250
          name: https
          protocol: TCP
        - containerPort: 8080
          name: metrics
          protocol: TCP
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 5
        resources:
          requests:
            memory: 25M
        securityContext:
          allowPrivilegeEscalation: false
          privileged: false
        volumeMounts:
        - mountPath: /etc/lakom/config
          name: lakom-config
          readOnly: true
        - mountPath: /etc/lakom/tls
          name: lakom-server-tls
          readOnly: true
        - mountPath: /var/run/secrets/gardener.cloud/shoot/generic-kubeconfig
          name: kubeconfig
          readOnly: true
      priorityClassName: gardener-system-300
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      serviceAccountName: extension-shoot-lakom-service
      volumes:
      - configMap:
          name: ` + lakomConfigConfigMapName + `
        name: lakom-config
      - name: lakom-server-tls
        secret:
          secretName: ` + serverTLSSecretName + `
      - name: kubeconfig
        projected:
          defaultMode: 420
          sources:
          - secret:
              items:
              - key: kubeconfig
                path: kubeconfig
              name: ` + genericKubeconfigSecretName + `
              optional: false
          - secret:
              items:
              - key: token
                path: token
              name: ` + shootAccessSecretName + `
              optional: false
status: {}
`
}

func expectedSeedPDB(namespace string) string {
	return `apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service
  namespace: ` + namespace + `
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  unhealthyPodEvictionPolicy: AlwaysAllow
status:
  currentHealthy: 0
  desiredHealthy: 0
  disruptionsAllowed: 0
  expectedPods: 0
`
}

func expectedSeedConfigMapLakomConfig(namespace, lakomConfigSecretName string, lakomConfig string) string {
	return `apiVersion: v1
data:
  config.yaml: |
    ` + strings.TrimSuffix(strings.ReplaceAll(lakomConfig, "\n", "\n    "), "\n    ") + `
immutable: true
kind: ConfigMap
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    resources.gardener.cloud/garbage-collectable-reference: "true"
  name: ` + lakomConfigSecretName + `
  namespace: ` + namespace + `
`
}

func expectedSeedService(namespace string) string {
	return `apiVersion: v1
kind: Service
metadata:
  annotations:
    networking.resources.gardener.cloud/from-all-scrape-targets-allowed-ports: '[{"protocol":"TCP","port":8080}]'
    networking.resources.gardener.cloud/from-all-webhook-targets-allowed-ports: '[{"protocol":"TCP","port":10250}]'
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service
  namespace: ` + namespace + `
spec:
  ports:
  - name: https
    port: 443
    protocol: TCP
    targetPort: 10250
  - name: metrics
    port: 2718
    protocol: TCP
    targetPort: 8080
  selector:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  trafficDistribution: PreferSameZone
  type: ClusterIP
status:
  loadBalancer: {}
`
}

func expectedSeedServiceAccount(namespace, serviceAccountName string) string {
	return `apiVersion: v1
automountServiceAccountToken: false
kind: ServiceAccount
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: ` + serviceAccountName + `
  namespace: ` + namespace + `
`
}

func expectedSeedVPA(namespace string) string {
	return `apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service
  namespace: ` + namespace + `
spec:
  resourcePolicy:
    containerPolicies:
    - containerName: lakom
      controlledResources:
      - memory
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: extension-shoot-lakom-service
  updatePolicy:
    updateMode: InPlaceOrRecreate
status: {}
`
}

func expectedGardenVirtualDeployment(replicas int32, genericKubeconfigSecretName, gardenAccessSecretName, image, lakomConfigConfigMapName, serverTLSSecretName, useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries string) string {
	var (
		genericKubeconfigSecretNameAnnotationKey = references.AnnotationKey("secret", genericKubeconfigSecretName)
		gardenAccessSecretNameAnnotationKey      = references.AnnotationKey("secret", gardenAccessSecretName)
		serverTLSSecretNameAnnotationKey         = references.AnnotationKey("secret", serverTLSSecretName)
		lakomConfigConfigMapNameAnnotationKey    = references.AnnotationKey("configmap", lakomConfigConfigMapName)

		annotations = []string{
			lakomConfigConfigMapNameAnnotationKey + ": " + lakomConfigConfigMapName,
			genericKubeconfigSecretNameAnnotationKey + ": " + genericKubeconfigSecretName,
			gardenAccessSecretNameAnnotationKey + ": " + gardenAccessSecretName,
			serverTLSSecretNameAnnotationKey + ": " + serverTLSSecretName,
		}
	)

	return `apiVersion: apps/v1
kind: Deployment
metadata:
  annotations:
    ` + strings.Join(annotations, "\n    ") + `
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    high-availability-config.resources.gardener.cloud/type: server
  name: extension-shoot-lakom-service-garden-virtual
  namespace: garden
spec:
  replicas: ` + fmt.Sprintf("%d", replicas) + `
  revisionHistoryLimit: 2
  selector:
    matchLabels:
      app.kubernetes.io/instance: extension-shoot-lakom-service-garden-virtual
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  strategy:
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
    type: RollingUpdate
  template:
    metadata:
      annotations:
        ` + strings.Join(annotations, "\n        ") + `
      labels:
        app.kubernetes.io/instance: extension-shoot-lakom-service-garden-virtual
        app.kubernetes.io/name: lakom
        app.kubernetes.io/part-of: shoot-lakom-service
        networking.gardener.cloud/to-blocked-cidrs: allowed
        networking.gardener.cloud/to-dns: allowed
        networking.gardener.cloud/to-private-networks: allowed
        networking.gardener.cloud/to-public-networks: allowed
        networking.resources.gardener.cloud/to-kube-apiserver-tcp-443: allowed
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
          - podAffinityTerm:
              labelSelector:
                matchLabels:
                  app.kubernetes.io/instance: extension-shoot-lakom-service-garden-virtual
                  app.kubernetes.io/name: lakom
                  app.kubernetes.io/part-of: shoot-lakom-service
              topologyKey: kubernetes.io/hostname
            weight: 100
      automountServiceAccountToken: false
      containers:
      - args:
        - --cache-ttl=10m0s
        - --cache-refresh-interval=30s
        - --lakom-config-path=/etc/lakom/config/config.yaml
        - --tls-cert-dir=/etc/lakom/tls
        - --health-bind-address=:8081
        - --metrics-bind-address=:8080
        - --port=10250
        - --use-only-image-pull-secrets=` + useOnlyImagePullSecrets + `
        - --insecure-allow-untrusted-images=` + allowUntrustedImages + `
        - --insecure-allow-insecure-registries=` + allowInsecureRegistries + `
        - --kubeconfig=/var/run/secrets/gardener.cloud/shoot/generic-kubeconfig/kubeconfig
        image: ` + image + `
        imagePullPolicy: IfNotPresent
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 10
        name: lakom
        ports:
        - containerPort: 10250
          name: https
          protocol: TCP
        - containerPort: 8080
          name: metrics
          protocol: TCP
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 5
        resources:
          requests:
            memory: 25M
        securityContext:
          allowPrivilegeEscalation: false
          privileged: false
        volumeMounts:
        - mountPath: /etc/lakom/config
          name: lakom-config
          readOnly: true
        - mountPath: /etc/lakom/tls
          name: lakom-server-tls
          readOnly: true
        - mountPath: /var/run/secrets/gardener.cloud/shoot/generic-kubeconfig
          name: kubeconfig
          readOnly: true
      priorityClassName: gardener-garden-system-200
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      serviceAccountName: extension-shoot-lakom-service-garden-virtual
      volumes:
      - configMap:
          name: ` + lakomConfigConfigMapName + `
        name: lakom-config
      - name: lakom-server-tls
        secret:
          secretName: ` + serverTLSSecretName + `
      - name: kubeconfig
        projected:
          defaultMode: 420
          sources:
          - secret:
              items:
              - key: kubeconfig
                path: kubeconfig
              name: ` + genericKubeconfigSecretName + `
              optional: false
          - secret:
              items:
              - key: token
                path: token
              name: ` + gardenAccessSecretName + `
              optional: false
status: {}
`
}

func expectedGardenVirtualPDB() string {
	return `apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-virtual
  namespace: garden
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/instance: extension-shoot-lakom-service-garden-virtual
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  unhealthyPodEvictionPolicy: AlwaysAllow
status:
  currentHealthy: 0
  desiredHealthy: 0
  disruptionsAllowed: 0
  expectedPods: 0
`
}

func expectedGardenVirtualService() string {
	return `apiVersion: v1
kind: Service
metadata:
  annotations:
    networking.resources.gardener.cloud/from-all-garden-scrape-targets-allowed-ports: '[{"protocol":"TCP","port":8080}]'
    networking.resources.gardener.cloud/from-all-webhook-targets-allowed-ports: '[{"protocol":"TCP","port":10250}]'
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-virtual
  namespace: garden
spec:
  ports:
  - name: https
    port: 443
    protocol: TCP
    targetPort: 10250
  - name: metrics
    port: 2718
    protocol: TCP
    targetPort: 8080
  selector:
    app.kubernetes.io/instance: extension-shoot-lakom-service-garden-virtual
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  trafficDistribution: PreferSameZone
  type: ClusterIP
status:
  loadBalancer: {}
`
}

func expectedGardenVirtualServiceAccount() string {
	return `apiVersion: v1
automountServiceAccountToken: false
kind: ServiceAccount
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-virtual
  namespace: garden
`
}

func expectedGardenVirtualVPA() string {
	return `apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-virtual
  namespace: garden
spec:
  resourcePolicy:
    containerPolicies:
    - containerName: lakom
      controlledResources:
      - memory
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: extension-shoot-lakom-service-garden-virtual
  updatePolicy:
    updateMode: InPlaceOrRecreate
status: {}
`
}

func expectedGardenVirtualServiceMonitor() string {
	return `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  labels:
    prometheus: garden
  name: garden-extension-shoot-lakom-service-garden-virtual
  namespace: garden
spec:
  endpoints:
  - metricRelabelings:
    - action: keep
      regex: ^(lakom_.*|controller_runtime_webhook_.*)$
      sourceLabels:
      - __name__
    port: metrics
  namespaceSelector: {}
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
`
}

func expectedGardenRuntimeDeployment(replicas int32, image, lakomConfigConfigMapName, serverTLSSecretName, useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries string) string {
	var (
		serverTLSSecretNameAnnotationKey      = references.AnnotationKey("secret", serverTLSSecretName)
		lakomConfigConfigMapNameAnnotationKey = references.AnnotationKey("configmap", lakomConfigConfigMapName)

		annotations = []string{
			lakomConfigConfigMapNameAnnotationKey + ": " + lakomConfigConfigMapName,
			serverTLSSecretNameAnnotationKey + ": " + serverTLSSecretName,
		}
	)

	return `apiVersion: apps/v1
kind: Deployment
metadata:
  annotations:
    ` + strings.Join(annotations, "\n    ") + `
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    high-availability-config.resources.gardener.cloud/type: server
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
spec:
  replicas: ` + fmt.Sprintf("%d", replicas) + `
  revisionHistoryLimit: 2
  selector:
    matchLabels:
      app.kubernetes.io/instance: extension-shoot-lakom-service-garden-runtime
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  strategy:
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
    type: RollingUpdate
  template:
    metadata:
      annotations:
        ` + strings.Join(annotations, "\n        ") + `
      labels:
        app.kubernetes.io/instance: extension-shoot-lakom-service-garden-runtime
        app.kubernetes.io/name: lakom
        app.kubernetes.io/part-of: shoot-lakom-service
        networking.gardener.cloud/to-blocked-cidrs: allowed
        networking.gardener.cloud/to-dns: allowed
        networking.gardener.cloud/to-private-networks: allowed
        networking.gardener.cloud/to-public-networks: allowed
        networking.gardener.cloud/to-runtime-apiserver: allowed
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
          - podAffinityTerm:
              labelSelector:
                matchLabels:
                  app.kubernetes.io/instance: extension-shoot-lakom-service-garden-runtime
                  app.kubernetes.io/name: lakom
                  app.kubernetes.io/part-of: shoot-lakom-service
              topologyKey: kubernetes.io/hostname
            weight: 100
      automountServiceAccountToken: true
      containers:
      - args:
        - --cache-ttl=10m0s
        - --cache-refresh-interval=30s
        - --lakom-config-path=/etc/lakom/config/config.yaml
        - --tls-cert-dir=/etc/lakom/tls
        - --health-bind-address=:8081
        - --metrics-bind-address=:8080
        - --port=10250
        - --use-only-image-pull-secrets=` + useOnlyImagePullSecrets + `
        - --insecure-allow-untrusted-images=` + allowUntrustedImages + `
        - --insecure-allow-insecure-registries=` + allowInsecureRegistries + `
        image: ` + image + `
        imagePullPolicy: IfNotPresent
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 10
        name: lakom
        ports:
        - containerPort: 10250
          name: https
          protocol: TCP
        - containerPort: 8080
          name: metrics
          protocol: TCP
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 5
        resources:
          requests:
            memory: 25M
        securityContext:
          allowPrivilegeEscalation: false
          privileged: false
        volumeMounts:
        - mountPath: /etc/lakom/config
          name: lakom-config
          readOnly: true
        - mountPath: /etc/lakom/tls
          name: lakom-server-tls
          readOnly: true
      priorityClassName: gardener-garden-system-200
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      serviceAccountName: extension-shoot-lakom-service-garden-runtime
      volumes:
      - configMap:
          name: ` + lakomConfigConfigMapName + `
        name: lakom-config
      - name: lakom-server-tls
        secret:
          secretName: ` + serverTLSSecretName + `
status: {}
`
}

func expectedGardenRuntimePDB() string {
	return `apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/instance: extension-shoot-lakom-service-garden-runtime
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  unhealthyPodEvictionPolicy: AlwaysAllow
status:
  currentHealthy: 0
  desiredHealthy: 0
  disruptionsAllowed: 0
  expectedPods: 0
`
}

func expectedGardenRuntimeService() string {
	return `apiVersion: v1
kind: Service
metadata:
  annotations:
    networking.resources.gardener.cloud/from-all-garden-scrape-targets-allowed-ports: '[{"protocol":"TCP","port":8080}]'
    networking.resources.gardener.cloud/from-all-webhook-targets-allowed-ports: '[{"protocol":"TCP","port":10250}]'
    networking.resources.gardener.cloud/from-world-to-ports: '[{"protocol":"TCP","port":10250}]'
    networking.resources.gardener.cloud/namespace-selectors: '[{"matchLabels":{"kubernetes.io/metadata.name":"garden"}}]'
    networking.resources.gardener.cloud/pod-label-selector-namespace-alias: extensions
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
spec:
  ports:
  - name: https
    port: 443
    protocol: TCP
    targetPort: 10250
  - name: metrics
    port: 2718
    protocol: TCP
    targetPort: 8080
  selector:
    app.kubernetes.io/instance: extension-shoot-lakom-service-garden-runtime
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  trafficDistribution: PreferSameZone
  type: ClusterIP
status:
  loadBalancer: {}
`
}

func expectedGardenRuntimeServiceAccount() string {
	return `apiVersion: v1
automountServiceAccountToken: true
kind: ServiceAccount
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
`
}

func expectedGardenRuntimeClusterRole() string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
rules:
- apiGroups:
  - ""
  resources:
  - secrets
  verbs:
  - get
`
}

func expectedGardenRuntimeClusterRoleBinding() string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: extension-shoot-lakom-service-garden-runtime
subjects:
- kind: ServiceAccount
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
`
}

func expectedGardenRuntimeVPA() string {
	return `apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
spec:
  resourcePolicy:
    containerPolicies:
    - containerName: lakom
      controlledResources:
      - memory
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: extension-shoot-lakom-service-garden-runtime
  updatePolicy:
    updateMode: InPlaceOrRecreate
status: {}
`
}

func expectedGardenRuntimeServiceMonitor() string {
	return `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  labels:
    prometheus: garden
  name: garden-extension-shoot-lakom-service-garden-runtime
  namespace: lakom-system
spec:
  endpoints:
  - metricRelabelings:
    - action: keep
      regex: ^(lakom_.*|controller_runtime_webhook_.*)$
      sourceLabels:
      - __name__
    port: metrics
  namespaceSelector: {}
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
`
}

func expectedSeedRuntimeDeployment(replicas int32, image, lakomConfigConfigMapName, serverTLSSecretName, useOnlyImagePullSecrets, allowUntrustedImages, allowInsecureRegistries string) string {
	var (
		serverTLSSecretNameAnnotationKey      = references.AnnotationKey("secret", serverTLSSecretName)
		lakomConfigConfigMapNameAnnotationKey = references.AnnotationKey("configmap", lakomConfigConfigMapName)

		annotations = []string{
			lakomConfigConfigMapNameAnnotationKey + ": " + lakomConfigConfigMapName,
			serverTLSSecretNameAnnotationKey + ": " + serverTLSSecretName,
		}
	)

	return `apiVersion: apps/v1
kind: Deployment
metadata:
  annotations:
    ` + strings.Join(annotations, "\n    ") + `
    resources.gardener.cloud/delete-on-invalid-update: "true"
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
    high-availability-config.resources.gardener.cloud/type: server
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
spec:
  replicas: ` + fmt.Sprintf("%d", replicas) + `
  revisionHistoryLimit: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  strategy:
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
    type: RollingUpdate
  template:
    metadata:
      annotations:
        ` + strings.Join(annotations, "\n        ") + `
      labels:
        app.kubernetes.io/name: lakom
        app.kubernetes.io/part-of: shoot-lakom-service
        networking.gardener.cloud/to-blocked-cidrs: allowed
        networking.gardener.cloud/to-dns: allowed
        networking.gardener.cloud/to-public-networks: allowed
        networking.gardener.cloud/to-runtime-apiserver: allowed
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
          - podAffinityTerm:
              labelSelector:
                matchLabels:
                  app.kubernetes.io/name: lakom
                  app.kubernetes.io/part-of: shoot-lakom-service
              topologyKey: kubernetes.io/hostname
            weight: 100
      automountServiceAccountToken: true
      containers:
      - args:
        - --cache-ttl=10m0s
        - --cache-refresh-interval=30s
        - --lakom-config-path=/etc/lakom/config/config.yaml
        - --tls-cert-dir=/etc/lakom/tls
        - --health-bind-address=:8081
        - --metrics-bind-address=:8080
        - --port=10250
        - --use-only-image-pull-secrets=` + useOnlyImagePullSecrets + `
        - --insecure-allow-untrusted-images=` + allowUntrustedImages + `
        - --insecure-allow-insecure-registries=` + allowInsecureRegistries + `
        image: ` + image + `
        imagePullPolicy: IfNotPresent
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 10
        name: lakom
        ports:
        - containerPort: 10250
          name: https
          protocol: TCP
        - containerPort: 8080
          name: metrics
          protocol: TCP
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8081
            scheme: HTTP
          initialDelaySeconds: 5
        resources:
          requests:
            memory: 25M
        securityContext:
          allowPrivilegeEscalation: false
          privileged: false
        volumeMounts:
        - mountPath: /etc/lakom/config
          name: lakom-config
          readOnly: true
        - mountPath: /etc/lakom/tls
          name: lakom-server-tls
          readOnly: true
      priorityClassName: gardener-system-900
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      serviceAccountName: extension-shoot-lakom-service-seed
      volumes:
      - configMap:
          name: ` + lakomConfigConfigMapName + `
        name: lakom-config
      - name: lakom-server-tls
        secret:
          secretName: ` + serverTLSSecretName + `
status: {}
`
}

func expectedSeedRuntimePDB() string {
	return `apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
  unhealthyPodEvictionPolicy: AlwaysAllow
status:
  currentHealthy: 0
  desiredHealthy: 0
  disruptionsAllowed: 0
  expectedPods: 0
`
}

func expectedSeedRuntimeService() string {
	return `apiVersion: v1
kind: Service
metadata:
  annotations:
    networking.resources.gardener.cloud/from-all-seed-scrape-targets-allowed-ports: '[{"protocol":"TCP","port":8080}]'
    networking.resources.gardener.cloud/from-all-webhook-targets-allowed-ports: '[{"protocol":"TCP","port":10250}]'
    networking.resources.gardener.cloud/from-world-to-ports: '[{"protocol":"TCP","port":10250}]'
    networking.resources.gardener.cloud/namespace-selectors: '[{"matchLabels":{"kubernetes.io/metadata.name":"garden"}}]'
    networking.resources.gardener.cloud/pod-label-selector-namespace-alias: extensions
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
spec:
  ports:
  - name: https
    port: 443
    protocol: TCP
    targetPort: 10250
  - name: metrics
    port: 2718
    protocol: TCP
    targetPort: 8080
  selector:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  trafficDistribution: PreferSameZone
  type: ClusterIP
status:
  loadBalancer: {}
`
}

func expectedSeedRuntimeServiceMonitor() string {
	return `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  labels:
    prometheus: seed
  name: seed-extension-shoot-lakom-service-seed
  namespace: kube-system
spec:
  endpoints:
  - metricRelabelings:
    - action: keep
      regex: ^(lakom_.*|controller_runtime_webhook_.*)$
      sourceLabels:
      - __name__
    port: metrics
  namespaceSelector: {}
  selector:
    matchLabels:
      app.kubernetes.io/name: lakom
      app.kubernetes.io/part-of: shoot-lakom-service
`
}

func expectedSeedRuntimeScrapeEgressNetworkPolicy() string {
	return `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  annotations:
    gardener.cloud/description: Allows egress from the seed Prometheus to the lakom
      metrics endpoint in the kube-system namespace. Hand-authored because GRM does
      not manage NetworkPolicies for Services in kube-system.
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: egress-to-kube-system-extension-shoot-lakom-service-seed-metrics
  namespace: garden
spec:
  egress:
  - ports:
    - port: 8080
      protocol: TCP
    to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          app.kubernetes.io/name: lakom
          app.kubernetes.io/part-of: shoot-lakom-service
  podSelector:
    matchLabels:
      networking.resources.gardener.cloud/to-all-seed-scrape-targets: allowed
  policyTypes:
  - Egress
`
}

func expectedSeedRuntimeServiceAccount() string {
	return `apiVersion: v1
automountServiceAccountToken: true
kind: ServiceAccount
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
`
}

func expectedSeedRuntimeClusterRole() string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
rules:
- apiGroups:
  - ""
  resources:
  - secrets
  verbs:
  - get
`
}

func expectedSeedRuntimeClusterRoleBinding() string {
	return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: extension-shoot-lakom-service-seed
subjects:
- kind: ServiceAccount
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
`
}

func expectedSeedRuntimeVPA() string {
	return `apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  labels:
    app.kubernetes.io/name: lakom
    app.kubernetes.io/part-of: shoot-lakom-service
  name: extension-shoot-lakom-service-seed
  namespace: kube-system
spec:
  resourcePolicy:
    containerPolicies:
    - containerName: lakom
      controlledResources:
      - memory
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: extension-shoot-lakom-service-seed
  updatePolicy:
    updateMode: InPlaceOrRecreate
status: {}
`
}
