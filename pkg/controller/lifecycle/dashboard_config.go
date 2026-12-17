// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"strings"

	"github.com/gardener/gardener-extension-shoot-lakom-service/pkg/constants"
)

// lakomWebhookNameSelector matches the names of all lakom webhooks (shoot, garden and seed variants).
const lakomWebhookNameSelector = `name=~".*lakom\\.service\\.extensions\\.gardener\\.cloud"`

var lakomWebhookNameSelectorJSON = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(lakomWebhookNameSelector)

// lakomJobSelectorJSON matches the scrape jobs of all lakom flavours, other components expose the same
// controller-runtime metrics.
const lakomJobSelectorJSON = `job=~\"` + constants.ExtensionServiceName + `.*\"`

// lakomDashboard returns the lakom Plutono dashboard JSON. The datasource is pinned via a hidden template variable,
// as the seed Plutono has no default datasource and Plutono v7.5 does not reliably bind hard-coded datasource names.
func lakomDashboard(uid, title, datasourceName string, includeAPIServerPanels bool) string {
	// The substituted panels carry their own leading comma, so the empty case keeps the array valid.
	apiServerPanels := ""
	if includeAPIServerPanels {
		apiServerPanels = "," + apiServerAdmissionPanels
	}

	d := strings.ReplaceAll(lakomDashboardTemplate, "@@UID@@", uid)
	d = strings.ReplaceAll(d, "@@TITLE@@", title)
	d = strings.ReplaceAll(d, "@@APISERVER_PANELS@@", apiServerPanels)
	d = strings.ReplaceAll(d, "@@LAKOM_JOB_SELECTOR@@", lakomJobSelectorJSON)
	return strings.ReplaceAll(d, "@@DATASOURCE@@", datasourceName)
}

const lakomDashboardTemplate = `{
  "annotations": {
    "list": [
      {
        "builtIn": 1,
        "datasource": "-- Grafana --",
        "enable": true,
        "hide": true,
        "iconColor": "rgba(0, 211, 255, 1)",
        "name": "Annotations & Alerts",
        "type": "dashboard"
      }
    ]
  },
  "editable": true,
  "gnetId": null,
  "graphTooltip": 0,
  "id": null,
  "links": [],
  "panels": [
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0},
      "id": 1,
      "title": "Tag Resolution Rate",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(lakom_admission_controller_resolved_tags_total[5m]))", "legendFormat": "resolved", "refId": "A"},
        {"expr": "sum(rate(lakom_admission_controller_resolved_tags_errors_total[5m]))", "legendFormat": "errors", "refId": "B"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 12, "x": 12, "y": 0},
      "id": 2,
      "title": "Signature Verification Rate",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(lakom_admission_controller_image_signature_check_total[5m])) by (verified)", "legendFormat": "verified={{verified}}", "refId": "A"},
        {"expr": "sum(rate(lakom_admission_controller_image_signature_check_errors_total[5m]))", "legendFormat": "errors", "refId": "B"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 12, "x": 0, "y": 8},
      "id": 3,
      "title": "Tag Resolution Cache Hit/Miss",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(lakom_admission_controller_resolved_tags_cache_total[5m])) by (status)", "legendFormat": "{{status}}", "refId": "A"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 12, "x": 12, "y": 8},
      "id": 4,
      "title": "Signature Check Cache Hit/Miss",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(lakom_admission_controller_image_signature_check_cache_total[5m])) by (status)", "legendFormat": "{{status}}", "refId": "A"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 24, "x": 0, "y": 16},
      "id": 5,
      "title": "Webhook Latency (p95)",
      "type": "graph",
      "targets": [
        {"expr": "histogram_quantile(0.95, sum(rate(controller_runtime_webhook_latency_seconds_bucket{@@LAKOM_JOB_SELECTOR@@}[5m])) by (le, webhook))", "legendFormat": "{{webhook}}", "refId": "A"}
      ]
    }@@APISERVER_PANELS@@
  ],
  "refresh": "30s",
  "schemaVersion": 25,
  "style": "dark",
  "tags": ["lakom", "shoot-lakom-service"],
  "templating": {"list": [
    {
      "current": {"selected": false, "text": "@@DATASOURCE@@", "value": "@@DATASOURCE@@"},
      "hide": 2,
      "includeAll": false,
      "multi": false,
      "name": "datasource",
      "options": [],
      "query": "prometheus",
      "refresh": 1,
      "regex": "@@DATASOURCE@@",
      "type": "datasource"
    }
  ]},
  "time": {"from": "now-3h", "to": "now"},
  "timepicker": {},
  "timezone": "",
  "title": "@@TITLE@@",
  "uid": "@@UID@@",
  "version": 1
}
`

var apiServerAdmissionPanels = `
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 8, "x": 0, "y": 24},
      "id": 6,
      "title": "API Server Admission Rejections",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(apiserver_admission_webhook_rejection_count{` + lakomWebhookNameSelectorJSON + `}[5m])) by (name, error_type)", "legendFormat": "{{name}} ({{error_type}})", "refId": "A"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 8, "x": 8, "y": 24},
      "id": 7,
      "title": "API Server -> Webhook Duration (p95)",
      "type": "graph",
      "targets": [
        {"expr": "histogram_quantile(0.95, sum(rate(apiserver_admission_webhook_admission_duration_seconds_bucket{` + lakomWebhookNameSelectorJSON + `}[5m])) by (le, name))", "legendFormat": "{{name}}", "refId": "A"}
      ]
    },
    {
      "datasource": "${datasource}",
      "fieldConfig": {"defaults": {"custom": {}}, "overrides": []},
      "gridPos": {"h": 8, "w": 8, "x": 16, "y": 24},
      "id": 8,
      "title": "API Server Admission Request Rate",
      "type": "graph",
      "targets": [
        {"expr": "sum(rate(apiserver_admission_webhook_request_total{` + lakomWebhookNameSelectorJSON + `}[5m])) by (name, rejected)", "legendFormat": "{{name}} (rejected={{rejected}})", "refId": "A"}
      ]
    }`
