
filter {

  # 1. Extract threshold hours
  grok {
    match => {
      "message" => ".*threshold_hours[^0-9]*(?P<threshold_hours>[0-9]+).*"
    }
    on_error => "threshold_error"
  }

  # 2. Extract reason
  grok {
    match => {
      "message" => ".*reason[^A-Za-z]*(?P<reason>No events found in the last [0-9]+h).*"
    }
    on_error => "reason_error"
  }

  # 3. Extract source key
  grok {
    match => {
      "message" => ".*source_key[^A-Za-z]*(?P<source_key>splunk\\|splunk\\|splunk_custom).*"
    }
    on_error => "source_key_error"
  }

  # 4. Extract monitoring details
  grok {
    match => {
      "message" => ".*monitoring_type[^A-Za-z]*(?P<monitoring_type>Log Source Monitoring).*"
    }
    on_error => "monitoring_error"
  }

  # 5. Extract description
  grok {
    match => {
      "message" => ".*description[^A-Za-z]*(?P<description>Log source not reporting: splunk\\|splunk\\|splunk_custom).*"
    }
    on_error => "description_error"
  }

  # 6. Extract log type
  grok {
    match => {
      "message" => ".*logtype[^A-Za-z]*(?P<logtype>splunk_custom).*"
    }
    on_error => "logtype_error"
  }

  # 7. UDM metadata mapping
  mutate {
    replace => {
      "event.idm.read_only_udm.metadata.event_type" => "GENERIC_EVENT"
      "event.idm.read_only_udm.metadata.vendor_name" => "Splunk"
      "event.idm.read_only_udm.metadata.product_name" => "Splunk"
      "event.idm.read_only_udm.metadata.product_event_type" => "Log Source Monitoring"
      "event.idm.read_only_udm.metadata.description" => "Log source not reporting: splunk|splunk|splunk_custom. No events found in the last 24h. Threshold: 24 hours"
      "event.idm.read_only_udm.metadata.product_log_id" => "splunk_custom"
    }
  }

  # 8. Build intermediate security result
  mutate {
    replace => {
      "security_result.severity" => "HIGH"
      "security_result.severity_details" => "ERROR"
      "security_result.summary" => "No events found in the last 24h"
    }
  }

  # 9. Merge repeated security_result field correctly
  mutate {
    merge => {
      "event.idm.read_only_udm.security_result" => "security_result"
    }
  }

  # 10. Generate UDM output
  mutate {
    merge => {
      "@output" => "event"
    }
  }

}
