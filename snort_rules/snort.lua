-- Snort 3 Inspector Configuration for Evasion Remediation Lab
-- Enables stream reassembly and HTTP normalization

HOME_NET = 'any'
EXTERNAL_NET = 'any'
HTTP_SERVERS = 'any'
HTTP_PORTS = '80, 8080'

-- 1. Stream IP Inspector: Reassembles fragmented IP packets
stream_ip = {
    max_frags = 65536,
    session_timeout = 30
}

-- 2. Stream TCP Inspector: Out-of-order segment reassembly
stream_tcp = {
    reassemble_async = true,
    overlap_limit = 10,
    policy = "linux"
}

-- 3. HTTP Inspector: Normalizes encoded URLs, Unicode, and chunked transfer
http_inspect = {
    normalize_utf = true,
    normalize_javascript = true,
    request_depth = -1,
    response_depth = -1,
    unzip = true,
    percent_u = true,
    utf_8 = true
}

-- 4. Alert Logging
alert_fast = {
    file = true,
    limit = 100
}
