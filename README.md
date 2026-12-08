
filter {

  # Initialize fields
  mutate {
    replace => {
      "threshold_hours" => ""
      "reason" => ""
      "source_key" => ""
      "vendor" => ""
      "product" => ""
      "monitoring_type" => ""
      "description" => ""
      "logtype" => ""
      "severity" => ""
    }
  }

  # Extract threshold hours
  grok {
    match => {
      "message" => ".*threshold_hours[^0-9]*(?P<threshold_hours>[0-9]+).*"
    }
    overwrite => ["threshold_hours"]
    on_error => "threshold_parse_failed"
  }

  # Extract reason
  grok {
    match => {
      "message" => ".*reason[^A-Za-z]*(?P<reason>No events found in the last [0-9]+h).*"
    }
    overwrite => ["reason"]
    on_error => "reason_parse_failed"
  }

  # Extract source key
  grok {
    match => {
      "message" => ".*source_key[^A-Za-z]*(?P<source_key>splunk\\|splunk\\|splunk_custom).*"
    }
    overwrite => ["source_key"]
    on_error => "source_key_parse_failed"
  }

  # Extract vendor and product
  grok {
    match => {
      "message" => ".*vendor[^A-Za-z]*(?P<vendor>splunk).*"
    }
    overwrite => ["vendor"]
    on_error => "vendor_parse_failed"
  }

  grok {
    match => {
      "message" => ".*product[^A-Za-z]*(?P<product>splunk).*"
    }
    overwrite => ["product"]
    on_error => "product_parse_failed"
  }

  # Extract monitoring type
  grok {
    match => {
      "message" => ".*monitoring_type[^A-Za-z]*(?P<monitoring_type>Log Source Monitoring).*"
    }
    overwrite => ["monitoring_type"]
    on_error => "monitoring_parse_failed"
  }

  # Extract description
  grok {
    match => {
      "message" => ".*description[^A-Za-z]*(?P<description>Log source not reporting: splunk\\|splunk\\|splunk_custom).*"
    }
    overwrite => ["description"]
    on_error => "description_parse_failed"
  }

  # Extract log type
  grok {
    match => {
      "message" => ".*logtype[^A-Za-z]*(?P<logtype>splunk_custom).*"
    }
    overwrite => ["logtype"]
    on_error => "logtype_parse_failed"
  }

  # Extract severity
  grok {
    match => {
      "message" => ".*severity[^A-Za-z]*(?P<severity>ERROR).*"
    }
    overwrite => ["severity"]
    on_error => "severity_parse_failed"
  }

  # Map fields to UDM
  mutate {
    replace => {
      "event.idm.read_only_udm.metadata.vendor_name" => "Splunk"
      "event.idm.read_only_udm.metadata.product_name" => "Splunk"
      "event.idm.read_only_udm.metadata.event_type" => "GENERIC_EVENT"
      "event.idm.read_only_udm.metadata.product_event_type" => "Log Source Monitoring"
      "event.idm.read_only_udm.metadata.description" => "%{description}"
      "event.idm.read_only_udm.metadata.product_log_id" => "%{logtype}"
      "event.idm.read_only_udm.security_result.severity" => "HIGH"
      "event.idm.read_only_udm.security_result.severity_details" => "%{severity}"
      "event.idm.read_only_udm.security_result.summary" => "%{reason}"
    }
  }

  # Output UDM event
  mutate {
    merge => {
      "@output" => "event"
    }
  }
}
