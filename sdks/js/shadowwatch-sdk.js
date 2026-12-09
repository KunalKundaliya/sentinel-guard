/**
 * SHADOWWATCH Lightweight JavaScript SDK (Node.js 18+ / Browser).
 */
export class ShadowWatchClient {
    constructor({ baseUrl, appId, apiKey, hmacSecret = null }) {
        this.baseUrl = baseUrl.replace(/\/+$/, '');
        this.appId = appId;
        this.apiKey = apiKey;
        this.hmacSecret = hmacSecret;
    }

    async track(event) {
        const payload = {
            event_id: event.event_id || `evt_${crypto.randomUUID()}`,
            app_id: this.appId,
            timestamp: event.timestamp || new Date().toISOString(),
            ...event,
        };

        return this.#send('/api/v1/events', payload);
    }

    async trackBatch(events) {
        const normalized = events.map((ev) => ({
            event_id: ev.event_id || `evt_${crypto.randomUUID()}`,
            app_id: this.appId,
            timestamp: ev.timestamp || new Date().toISOString(),
            ...ev,
        }));

        return this.#send('/api/v1/events/batch', { events: normalized });
    }

    async #send(path, bodyObj) {
        const rawBody = JSON.stringify(bodyObj);
        const timestamp = String(Math.floor(Date.now() / 1000));
        const nonce = crypto.randomUUID();
        const headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'X-ShadowWatch-Key': this.apiKey,
            'X-ShadowWatch-Timestamp': timestamp,
            'X-ShadowWatch-Nonce': nonce,
        };

        if (this.hmacSecret && globalThis.crypto?.subtle) {
            const enc = new TextEncoder();
            const key = await globalThis.crypto.subtle.importKey(
                'raw',
                enc.encode(this.hmacSecret),
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
            const sigBuf = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(`${timestamp}.${rawBody}`));
            headers['X-ShadowWatch-Signature'] = Array.from(new Uint8Array(sigBuf))
                .map((b) => b.toString(16).padStart(2, '0'))
                .join('');
        }

        const res = await fetch(`${this.baseUrl}${path}`, {
            method: 'POST',
            headers,
            body: rawBody,
        });

        return res.json();
    }
}
