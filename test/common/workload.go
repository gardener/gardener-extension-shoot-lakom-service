// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/lakom/config"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// LocalRegistry is the registry of the local (kind-based) Gardener landscape. The test runner pushes images here
// and the lakom webhooks fetch manifests and signatures from the same address.
const LocalRegistry = "registry.local.gardener.cloud:5001"

// BuildPod returns a Pod in the given namespace referencing the given image. The image is a randomly-generated OCI
// artifact that cannot actually start; the tests only assert on the admission decision, so the image is never
// pulled and imagePullPolicy is set to Never.
func BuildPod(name, imageRef, namespace string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{{
				Name:            "test",
				Image:           imageRef,
				ImagePullPolicy: corev1.PullNever,
			}},
		},
	}
}

// TrustedKeysYAML returns the "keys" Secret payload carrying a single trusted public key.
func TrustedKeysYAML(name, publicKeyPEM string) (string, error) {
	b, err := yaml.Marshal([]config.Key{{Name: name, Key: publicKeyPEM}})
	return string(b), err
}
