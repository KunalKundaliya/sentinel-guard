# SHADOWWATCH Python SDK

Zero-dependency Python 3.9+ SDK using only the Python standard library (`urllib`, `hmac`, `hashlib`).

## Installation

```bash
pip install -e ./sdks/python
```

Or add `sdks/python` to `PYTHONPATH`.

## Quick Start

```python
from shadowwatch import ShadowWatchClient

shadowwatch = ShadowWatchClient(
    base_url="https://shadowwatch.example.com",
    app_id="storefront_prod",
    api_key="sw_live_your_api_key",
    hmac_secret="sw_sec_your_hmac_secret",
    timeout=3.0,
    max_retries=3,
    base_backoff=0.15,
    fail_silent=False,
)

shadowwatch.track(
    "user.login",
    user_id,
    {"method": "password", "mfa_verified": True},
    ip_address="192.0.2.15",
    session_id="sess_123",
)
```

## Batch Submission

```python
shadowwatch.track_batch([
    {"event_type": "login.failed", "user_id": "u_42", "ip_address": "198.51.100.4"},
    {"event_type": "password.reset", "user_id": "u_42", "ip_address": "198.51.100.4"},
])
```

## Integration Tests

```bash
python sdks/python/tests/test_integration.py
```
