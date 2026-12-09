import os
from shadowwatch import ShadowWatchClient, ShadowWatchError

shadowwatch = ShadowWatchClient(
    base_url=os.getenv("SHADOWWATCH_URL", "http://127.0.0.1:8080"),
    app_id="storefront_prod",
    api_key="sw_live_demo_storefront_key_001",
    hmac_secret="sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a",
    timeout=3.0,
    max_retries=3,
)

user_id = "user_alice"
metadata = {"method": "password", "mfa_verified": True}

try:
    res = shadowwatch.track("user.login", user_id, metadata, ip_address="192.0.2.15")
    print("Single event:", res)

    batch_res = shadowwatch.track_batch([
        {"event_type": "profile.update", "user_id": user_id, "ip_address": "192.0.2.15", "metadata": {"field": "email"}},
        {"event_type": "user.logout", "user_id": user_id, "ip_address": "192.0.2.15"},
    ])
    print("Batch events:", batch_res)
except ShadowWatchError as err:
    print(f"SHADOWWATCH SDK Error [{err.error_code}]: {err}")
