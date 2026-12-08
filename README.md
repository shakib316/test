

filter {

  # ==========================================
  # 1. INITIALIZE VARIABLES
  # ==========================================

  mutate {
    replace => {
      "source_key" => ""
      "vendor" => ""
      "product" => ""
      "source_logtype" => ""
      "logtype" => ""
      "threshold_hours" => ""
      "reason" => ""
      "monitoring_type" => ""
      "description" => ""
      "severity" => ""
    }
  }

  # ==========================================
  # 2. EXTRACT SOURCE KEY
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?source_key[^A-Za-z0-9_]*[ \t]*(?P<source_key>[^\r\n]+)"
    }
    overwrite => ["source_key"]
    on_error => "source_key_error"
  }

  # ==========================================
  # 3. EXTRACT VENDOR AND PRODUCT
  # FROM SOURCE KEY
  # ==========================================

  grok {
    match => {
      "source_key" => "^[^A-Za-z0-9]*(?P<vendor>[^|]+)\|(?P<product>[^|]+)\|(?P<source_logtype>[^|\r\n]+)"
    }
    overwrite => ["vendor", "product", "source_logtype"]
    on_error => "source_split_error"
  }

  # ==========================================
  # 4. EXTRACT LOG TYPE
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?logtype[^A-Za-z0-9_]*[ \t]*(?P<logtype>[A-Za-z0-9_.-]+)"
    }
    overwrite => ["logtype"]
    on_error => "logtype_error"
  }

  # Use source key logtype if direct extraction fails
  if [logtype] == "" {
    mutate {
      replace => {
        "logtype" => "%{source_logtype}"
      }
    }
  }

  # ==========================================
  # 5. EXTRACT THRESHOLD HOURS
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?threshold_hours[^0-9]*(?P<threshold_hours>[0-9]+)"
    }
    overwrite => ["threshold_hours"]
    on_error => "threshold_error"
  }

  # ==========================================
  # 6. EXTRACT REASON
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?reason[^A-Za-z]*(?P<reason>[^\r\n]+)"
    }
    overwrite => ["reason"]
    on_error => "reason_error"
  }

  # ==========================================
  # 7. EXTRACT MONITORING TYPE
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?monitoring_type[^A-Za-z]*(?P<monitoring_type>[^\r\n]+)"
    }
    overwrite => ["monitoring_type"]
    on_error => "monitoring_error"
  }

  # ==========================================
  # 8. EXTRACT DESCRIPTION
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?description[^A-Za-z]*(?P<description>[^\r\n]+)"
    }
    overwrite => ["description"]
    on_error => "description_error"
  }

  # ==========================================
  # 9. EXTRACT SEVERITY
  # ==========================================

  grok {
    match => {
      "message" => "(?s).*?severity[^A-Za-z]*(?P<severity>CRITICAL|ERROR|WARNING|WARN|INFO|INFORMATIONAL)"
    }
    overwrite => ["severity"]
    on_error => "severity_error"
  }

  # ==========================================
  # 10. COMMON UDM METADATA MAPPING
  # ==========================================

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

  # ==========================================
  # 11. ADDITIONAL FIELD - VENDOR
  # ==========================================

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

  # ==========================================
  # 12. ADDITIONAL FIELD - PRODUCT
  # ==========================================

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

  # ==========================================
  # 13. ADDITIONAL FIELD - LOGTYPE
  # ==========================================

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

  # ==========================================
  # 14. ADDITIONAL FIELD - SOURCE KEY
  # ==========================================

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

  # ==========================================
  # 15. ADDITIONAL FIELD - THRESHOLD
  # ==========================================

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

  # ==========================================
  # 16. ADDITIONAL FIELD - MONITORING TYPE
  # ==========================================

  if [monitoring_type] != "" {
    mutate {
      replace => {
        "monitoring_field.key" => "monitoring_type"
        "monitoring_field.value.string_value" => "%{monitoring_type}"
      }
    }

    mutate {
      merge => {
        "event.idm.read_only_udm.additional.fields" => "monitoring_field"
      }
    }
  }

  # ==========================================
  # 17. MAP SECURITY SEVERITY
  # ==========================================

  if [severity] == "CRITICAL" {
    mutate {
      replace => {
        "_security_result.severity" => "CRITICAL"
      }
    }
  } else if [severity] == "ERROR" {
    mutate {
      replace => {
        "_security_result.severity" => "HIGH"
      }
    }
  } else if [severity] == "WARNING" or [severity] == "WARN" {
    mutate {
      replace => {
        "_security_result.severity" => "MEDIUM"
      }
    }
  } else if [severity] == "INFO" or [severity] == "INFORMATIONAL" {
    mutate {
      replace => {
        "_security_result.severity" => "INFORMATIONAL"
      }
    }
  }

  if [severity] != "" {
    mutate {
      replace => {
        "_security_result.severity_details" => "%{severity}"
      }
    }
  }

  if [reason] != "" {
    mutate {
      replace => {
        "_security_result.summary" => "%{reason}"
      }
    }
  }

  # ==========================================
  # 18. MERGE SECURITY RESULT
  # ==========================================

  if [severity] != "" or [reason] != "" {
    mutate {
      merge => {
        "event.idm.read_only_udm.security_result" => "_security_result"
      }
    }
  }

  # ==========================================
  # 19. GENERATE UDM OUTPUT
  # ==========================================

  mutate {
    merge => {
      "@output" => "event"
    }
  }

}
