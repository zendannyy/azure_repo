
resource "azurerm_resource_group" "Sentinel-Resource-Group" {
  name     = "Microsoft-Sentinel-Resource-Group"
  location = "West US"
}

resource "azurerm_log_analytics_workspace" "sentinel" {
  name                = "Microsoft-Sentinel-Workspace"
  location            = azurerm_resource_group.Sentinel-Resource-Group.location
  resource_group_name = azurerm_resource_group.Sentinel-Resource-Group.name
}

resource "azurerm_sentinel_alert_rule_scheduled" "analytic" {
  name                       = "c1c9d894-7829-43f2-8164-93586d5b2750"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.sentinel.id
  display_name               = "Curl From Telegram"
  description                = "Detects curl.exe invoked with Telegram-related URLs or writing output under AppData\\Local\\Temp, which can indicate payload staging or C2 retrieval via Telegram."
  enabled                    = true
  query                      = "DeviceProcessEvents\n| where FolderPath endswith \"\\\\curl.exe\" and (ProcessCommandLine contains \"api.telegram.org/s/\" or ProcessCommandLine contains \"telegram.me/s/\" or ProcessCommandLine contains \"-o\" or ProcessCommandLine contains \"\\\\AppData\\\\Local\\\\Temp\\\\\")\n"
  query_frequency            = "P1D"
  query_period               = "P1D"
  severity                   = "Medium"
  suppression_duration       = "PT1H"
  suppression_enabled        = false
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["CommandAndControl"]
}
