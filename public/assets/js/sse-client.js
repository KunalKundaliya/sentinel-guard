/**
 * SHADOWWATCH Server-Sent Events (SSE) real-time telemetry client.
 */
(function (global) {
    'use strict';

    class ShadowWatchStream {
        constructor(url) {
            this.url = url;
            this.source = null;
            this.listeners = new Map();
            this.failures = 0;
            this.fallback = false;
        }

        on(eventName, handler) {
            if (!this.listeners.has(eventName)) {
                this.listeners.set(eventName, []);
            }
            this.listeners.get(eventName).push(handler);
            return this;
        }

        emit(eventName, payload) {
            const list = this.listeners.get(eventName) || [];
            for (const fn of list) {
                try {
                    fn(payload);
                } catch (err) {
                    console.error('[ShadowWatchStream] listener error:', err);
                }
            }
        }

        connect() {
            if (this.source) {
                this.source.close();
            }

            this.failures = 0;
            this.emit('status', { connected: false, state: 'connecting', fallback: false });
            if (typeof global.EventSource !== 'function') {
                this.fallback = true;
                this.emit('status', { connected: false, state: 'fallback', fallback: true });
                return this;
            }

            try {
                this.source = new EventSource(this.url, { withCredentials: true });
            } catch (err) {
                this.fallback = true;
                this.emit('status', { connected: false, state: 'fallback', fallback: true, error: err.message });
                return this;
            }

            this.source.onopen = () => {
                this.failures = 0;
                this.fallback = false;
                this.emit('status', { connected: true, state: 'live', fallback: false });
            };

            this.source.onerror = () => {
                this.failures += 1;
                const fallback = this.failures >= 3;
                this.fallback = fallback;
                this.emit('status', {
                    connected: false,
                    state: fallback ? 'fallback' : 'reconnecting',
                    reconnecting: !fallback,
                    fallback,
                });
            };

            ['snapshot', 'security_event', 'threat_alert', 'user_profile'].forEach((type) => {
                this.source.addEventListener(type, (e) => {
                    try {
                        const data = JSON.parse(e.data);
                        this.emit(type, data);
                    } catch (err) {
                        console.error('[ShadowWatchStream] parse error:', err);
                    }
                });
            });
        }

        close() {
            if (this.source) {
                this.source.close();
                this.source = null;
            }
            this.emit('status', { connected: false, state: 'closed', fallback: false });
        }
    }

    global.ShadowWatchStream = ShadowWatchStream;
})(window);
