terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}


terraform {
  backend "azurerm" {
    resource_group_name  = "Microsoft-Sentinel-Resource-Group"
    storage_account_name = "sttfstatesentinel01"
    container_name       = "state"
    key                  = "network/terraform.tfstate"
    use_azuread_auth     = true
    tenant_id            = "a58b2c95-e15d-47fd-b9fc-888b8117f394"
    subscription_id      = "cb7ee224-3e31-47f6-941a-b785c4ed6ff3"
  }
}
