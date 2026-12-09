// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"encoding/json"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("lakomDashboard", func() {
	panelExprs := func(includeAPIServerPanels bool) []string {
		var dashboard struct {
			Panels []struct {
				Targets []struct {
					Expr string `json:"expr"`
				} `json:"targets"`
			} `json:"panels"`
		}
		Expect(json.Unmarshal([]byte(lakomDashboard("uid", "title", "prometheus", includeAPIServerPanels)), &dashboard)).To(Succeed())

		var exprs []string
		for _, p := range dashboard.Panels {
			for _, t := range p.Targets {
				exprs = append(exprs, t.Expr)
			}
		}
		return exprs
	}

	DescribeTable("should only query lakom series",
		func(includeAPIServerPanels bool) {
			exprs := panelExprs(includeAPIServerPanels)
			Expect(exprs).NotTo(BeEmpty())

			for _, expr := range exprs {
				switch {
				case strings.Contains(expr, "lakom_admission_controller_"):
					// Only exposed by lakom.
				case strings.Contains(expr, "apiserver_admission_webhook_"):
					Expect(expr).To(ContainSubstring(lakomWebhookNameSelector), expr)
				default:
					Expect(expr).To(ContainSubstring(`job=~"extension-shoot-lakom-service.*"`), expr)
				}
			}
		},
		Entry("without apiserver panels", false),
		Entry("with apiserver panels", true),
	)
})
