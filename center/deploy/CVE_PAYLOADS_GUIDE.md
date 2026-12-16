# CVE Payload & Combination Guide for AtlasSecOps

## Overview

This guide describes the CVE payload generation system integrated with the AtlasSecOps lab probe framework. All payloads are designed for **authorized sandbox environments only** - see `deploy/LAB.md` for security constraints.

## Payload Generator Module

Location: `src/atlasec/cve_poc/payloads/__init__.py`

The `PayloadGenerator` class provides static methods for generating various types of exploit payloads:

### Available Payload Types

| Type | Method | Description |
|------|--------|-------------|
| **SQL Injection** | `sql()`, `sqli_error_single()`, `sqli_boolean_and()`, `sqli_time_mysql()` | Error-based, boolean blind, time-based payloads |
| **XSS** | `xss_reflected()` | Reflected XSS payloads for HTML, JSON, plain contexts |
| **SSTI** | `ssti()` | Template injection payloads (Java, Django, combined) |
| **LFI** | `lfi()` | Path traversal payloads for generic, WordPress, Django |
| **Command Injection** | `cmpi()` | Command injection with marker (`atlasCmd9359`) and/or sleep delay |
| **IP Spoofing** | `ip_spoof()` | XFF-like header values with RFC 5737 TEST-NET-3 sentinels |
| **URI IP Param** | `uri_ip_param()` | SIP parameter values for URI-based testing |
| **CMS Traversal** | `cms_traversal()` | CMS-specific path traversal payloads |

### Usage Example

```python
from src.atlasec.cve_poc.payloads import PayloadGenerator

# SQL injection single quote
sql_payload = PayloadGenerator.sqli_error_single()
# {'value': "'", 'type': 'sqli', 'category': 'error_based_single'}

# XSS reflected in HTML context
xss_payload = PayloadGenerator.xss_reflected(html=True)
# {'value': '<svg/onload=atlasxss9359()>', 'type': 'xss', 'context': 'html'}

# Command injection with marker and sleep
cmdi_payload = PayloadGenerator.cmpi(marker=True, sleep=True)
# {'value': ';echo atlasCmd9359;sleep 2;', 'type': 'cmdi', 'marker': True, 'sleep': True}

# IP spoofing X-Forwarded-For with sentinel
ip_payload = PayloadGenerator.ip_spoof("xff")
# {'value': '203.0.113.', 'type': 'ip_spoof', 'header': 'xff'}
```

### CVE Configuration Files

Location: `src/atlasec/cve_poc/chains/*.yml`

CVE combination chains are defined in YAML files. Each configuration specifies:

- **steps**: Ordered list of verification steps
- **evaluation**: Assessment mode and required states
- **description**: Human-readable description

#### Example: `cve_2023_0001.yaml`

```yaml
id: cve-2023-0001
title: SQL注入 + IP伪造组合
steps:
  - ref: sqli_base
    title: 基础SQL注入测试
  - ref: xff_probe
    title: XFF头探测
evaluation:
  mode: assessment
  required_states:
    sqli_base: "risk"
    xff_probe: "risk"
description: "SQL注入与IP伪造的组合检测"
```

#### Available Profile IDs

| ID | Name | Description |
|----|------|-------------|
| `cve_2023_0001` | SQL注入 + IP伪造组合 | SQL错误注入与XFF头探测 |
| `cve_2021_0002` | XSS + CDN Host 探测 | 反射型XSS与CDN节点Host头探测 |
| `cve_2020_0003` | SSTI + SQL注入组合 | 模板注入与布尔盲注SQL注入 |
| `cve_2022_0001` | XSS + SQL注入组合链 | 反射型XSS与布尔盲注SQL注入 |
| `cve_2021_0003` | SSTI + LFI 组合链 | 模板注入与路径遍versal |
| `cve_2020_0004` | IP伪造 + CMDI 组合链 | IP伪造与命令注入 |

## Integration with Lab Probe Framework

### Generating Chain Payloads

```python
from src.atlasec.cve_poc.payloads import generate_chain_payloads

# Generate all payloads for a CVE profile
chain = generate_chain_payloads("cve_2023_0001")
# Returns list of dicts with: type, parameter, payload, metadata
```

### Integration Points

1. **`lab_probes.py` probe_input()**: Use generated payloads with `_set_value()` to test parameters
2. **`lab_probes.py` probe_ip()**: Use `ip_spoof()` header values for XFF testing
3. **Custom handlers**: Payload dicts can be directly used in test handlers

### Sandbox Safety Features

- All payloads operate within the `probe_input()`/`probe_ip()` framework
- No automatic exploitation or payload delivery to production targets
- Results marked as `risk`/`review` evidence candidates, not confirmed vulnerabilities
- Rate-limited: ~1 request/second per task, max 160 requests per run
- Environment variable references (`${ENV_VAR}`) supported for credentials

## Adding New CVE Profiles

### 1. YAML Chain Definition

Create a new file in `src/atlasec/cve_poc/chains/`:

```yaml
id: cve-xxxx-title
title: CVE-xxxx 描述
steps:
  - ref: step1
    title: 第一步标题
  - ref: step2
    title: 第二步标题
evaluation:
  mode: assessment
  required_states:
    step1: "risk"
    step2: "risk"
description: CVE详细描述
```

### 2. Add to CVE_PROFILES Dictionary

Update `src/atlasec/cve_poc/payloads/__init__.py`:
```python
CVE_PROFILES["cve-xxxx-title"] = {
    "name": "CVE-xxxx 名称",
    "description": "CVE-xxxx 描述",
    "steps": [...],
    "expected_outcomes": {...},
}
```

### 3. Test the New Profile

```python
from atlasec.cve_poc.payloads import get_profile, generate_chain_payloads

profile = get_profile("cve-xxxx-title")
chain = generate_chain_payloads("cve-xxxx-title")
# Verify chain has expected steps and payload types
```

## Security Constraints

### Mandatory Red Lines

1. **Sandbox Only**: All payloads require `"sandbox": true` configuration
2. **Authorized Targets**: Only HTTPS public addresses belonging to approved, managed assets
3. **No Credential Persistence**: Environment variable references only, no stored secrets
4. **Evidence Candidate Status**: Results default to `suspected`/`review`, never auto-confirm
5. **Rate Limiting**: Single-threaded serial execution, ~1 req/s, max 160/run
6. **No Raw Body Storage**: Response bodies never persisted to database
7. **No Redirect Following**: Probes do not follow HTTP redirects

### Permissions

- **Management**: Admin only can submit/Cancel lab probe tasks
- **Scanner Import**: `security_analyst`/`admin` can import Nuclei/ZAP results
- **Scanner Review**: `security_analyst`/`admin` can change finding statuses
- **Payload Generation**: All profiles accessible within sandbox-configured sessions

## API Endpoints

| Endpoint | Method | Description | Required Role |
|----------|--------|-------------|---------------|
| `/api/lab-probes` | POST | Submit/Cancel verification task | Admin |
| `/api/scanner-import` | POST | Import Nuclei/ZAP results | security_analyst/admin |
| `/api/scanner-review` | POST | Change finding status | security_analyst/admin |
| `/api/security` | GET | Get security status including CVE profiles | All authenticated |

## Example: Full CVE Chain Execution

```python
import json
from src.atlasec.cve_poc.payloads import PayloadGenerator, generate_chain_payloads

# 1. Generate payloads for CVE-2023-0001 profile
chain = generate_chain_payloads("cve_2023_0001")

# 2. Execute via lab probe framework
for step in chain:
    if step["type"] == "sqli":
        # Apply SQL payload to target parameter
        modified_spec = set_value(base_spec, step["parameter"], step["payload"]["value"])
        # Send via prober.send(modified_spec)
        
    elif step["type"] == "ip_spoof":
        # Apply XFF header
        response = prober.send(dict(base_spec, headers={**base_spec["headers"], step["header"]: step["payload"]["value"]}))

# 3. Results are evidence candidates only
# - SQLi: Check for error messages, status/length differences
# - IP spoof: Check for sentinel reflection or status changes
```

## Troubleshooting

### Common Issues

1. **Profile not found**: Ensure profile ID exists in `CVE_PROFILES` dict AND YAML file exists in `chains/`
2. **Unexpected payload type**: Check step `"type"` matches expected values (`sqli`, `xss`, etc.)
3. **Sandbox restrictions**: Verify target config has `"sandbox": true`
4. **Missing environment variables**: Ensure required `${ENV_VAR}` are set in Worker environment
5. **Rate limiting**: Tasks auto-stop after 30 min or 160 requests, whichever comes first

### Getting Help

- Review `deploy/LAB.md` for complete sandbox constraints
- Check `center/tests/test_lab.py` for integration test patterns
- Contact system admin for permission issues
