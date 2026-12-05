#!/usr/bin/env bash
terraform import 'azurerm_sentinel_alert_rule_scheduled.rule["CurlFromTelegram"]' \
  /subscriptions/<subscription>/resourceGroups/Microsoft-Sentinel-Resource-Group/providers/Microsoft.OperationalInsights/workspaces/Microsoft-Sentinel-Workspace/providers/Microsoft.SecurityInsights/alertRules/c1c9d894-7829-43f2-8164-93586d5b2750
