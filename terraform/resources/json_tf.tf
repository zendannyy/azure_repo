locals {
  # get json
  rule_file = jsondecode(file("${path.module}/CurlFromTelegram.json"))

  # get all rules
  # all_rules = [for rule in local.rule_data.users : rule.rule_name]
  props = local.rule_file.resources[0].properties
}

output "rules" {
  value = [local.props.displayName]
}
