

# 14. Merge security result only when data exists

if [severity] != "" or [reason] != "" {

  mutate {
    merge => {
      "event.idm.read_only_udm.security_result" => "security_result"
    }
    on_error => "security_result_merge_error"
  }

}





filter {

  # 1. Initialize fields
  mutate {
    replace => {
      "vendor" => ""
      "product" => ""
      "logtype" => ""
      "source_key" => ""
      "threshold_hours" => ""
      "reason" => ""
      "monitoring_type" => ""
      "description" => ""
      "severity" => ""
    }
  }

  # 2. Extract vendor dynamically
  grok {
    match => {
      "message" => "(?m).*vendor[^A-Za-z0-9]*(?P<vendor>[A-Za-z0-9_.-]+).*"
    }
    on_error => "vendor_error"
  }

  # 3. Extract product dynamically
  grok {
    match => {
      "message" => "(?m).*product[^A-Za-z0-9]*(?P<product>[^\\r\\n]+)"
    }
    on_error => "product_error"
  }

  # 4. Extract logtype dynamically
  grok {
    match => {
      "message" => "(?m).*logtype[^A-Za-z0-9]*(?P<logtype>[A-Za-z0-9_.-]+).*"
    }
    on_error => "logtype_error"
  }

  # 5. Extract source key dynamically
  grok {
    match => {
      "message" => "(?m).*source_key[^A-Za-z0-9]*(?P<source_key>[^\\r\\n]+)"
    }
    on_error => "source_key_error"
  }

  # 6. Extract threshold
  grok {
    match => {
      "message" => "(?m).*threshold_hours[^0-9]*(?P<threshold_hours>[0-9]+).*"
    }
    on_error => "threshold_error"
  }

  # 7. Extract reason
  grok {
    match => {
      "message" => "(?m).*reason[^A-Za-z]*(?P<reason>[^\\r\\n]+)"
    }
    on_error => "reason_error"
  }

  # 8. Extract monitoring type
  grok {
    match => {
      "message" => "(?m).*monitoring_type[^A-Za-z]*(?P<monitoring_type>[^\\r\\n]+)"
    }
    on_error => "monitoring_error"
  }

  # 9. Extract description
  grok {
    match => {
      "message" => "(?m).*description[^A-Za-z]*(?P<description>[^\\r\\n]+)"
    }
    on_error => "description_error"
  }

  # 10. Extract severity
  grok {
    match => {
      "message" => "(?m).*severity[^A-Za-z]*(?P<severity>ERROR|WARNING|WARN|INFO|CRITICAL).*"
    }
    on_error => "severity_error"
  }

  # 11. Common UDM mapping
  mutate {
    replace => {
      "event.idm.read_only_udm.metadata.event_type" => "GENERIC_EVENT"
      "event.idm.read_only_udm.metadata.product_event_type" => "SIEM LS Monitoring"
    }
  }

  if [vendor] != "" {
    mutate {
      replace => {
        "event.idm.read_only_udm.metadata.vendor_name" => "%{vendor}"
      }
    }
  }

  if [product] != "" {
    mutate {
      replace => {
        "event.idm.read_only_udm.metadata.product_name" => "%{product}"
      }
    }
  }

  if [logtype] != "" {
    mutate {
      replace => {
        "event.idm.read_only_udm.metadata.product_log_id" => "%{logtype}"
      }
    }
  }

  if [description] != "" {
    mutate {
      replace => {
        "event.idm.read_only_udm.metadata.description" => "%{description}"
      }
    }
  }

  # 12. Map dynamic additional fields

  if [vendor] != "" {
    mutate {
      replace => {
        "vendor_field.key" => "vendor"
        "vendor_field.value.string_value" => "%{vendor}"
      }
    }
    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "vendor_field"
      }
    }
  }

  if [product] != "" {
    mutate {
      replace => {
        "product_field.key" => "product"
        "product_field.value.string_value" => "%{product}"
      }
    }
    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "product_field"
      }
    }
  }

  if [logtype] != "" {
    mutate {
      replace => {
        "logtype_field.key" => "logtype"
        "logtype_field.value.string_value" => "%{logtype}"
      }
    }
    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "logtype_field"
      }
    }
  }

  if [source_key] != "" {
    mutate {
      replace => {
        "source_field.key" => "source_key"
        "source_field.value.string_value" => "%{source_key}"
      }
    }
    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "source_field"
      }
    }
  }

  if [threshold_hours] != "" {
    mutate {
      replace => {
        "threshold_field.key" => "threshold_hours"
        "threshold_field.value.string_value" => "%{threshold_hours}"
      }
    }
    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "threshold_field"
      }
    }
  }

  # 13. Dynamic severity mapping
  if [severity] == "ERROR" {
    mutate {
      replace => {
        "security_result.severity" => "HIGH"
      }
    }
  } else if [severity] == "CRITICAL" {
    mutate {
      replace => {
        "security_result.severity" => "CRITICAL"
      }
    }
  } else if [severity] == "WARNING" or [severity] == "WARN" {
    mutate {
      replace => {
        "security_result.severity" => "MEDIUM"
      }
    }
  } else if [severity] == "INFO" {
    mutate {
      replace => {
        "security_result.severity" => "INFORMATIONAL"
      }
    }
  }

  if [severity] != "" {
    mutate {
      replace => {
        "security_result.severity_details" => "%{severity}"
      }
    }
  }

  if [reason] != "" {
    mutate {
      replace => {
        "security_result.summary" => "%{reason}"
      }
    }
  }

  # 14. Merge security result
  if [security_result] != "" {
    mutate {
      merge => {
        "event.idm.read_only_udm.security_result" => "security_result"
      }
    }
  }

  # 15. Generate UDM output
  mutate {
    merge => {
      "@output" => "event"
    }
  }

}
