/**
 * SHADOWWATCH Custom Desktop Cursor
 * Active only on fine-pointer desktop devices and respects reduced-motion preferences.
 */
(function () {
    'use strict';

    const cursor = document.getElementById('sw-cursor');
    if (!cursor) return;

    const isFinePointer = window.matchMedia('(pointer: fine)').matches;
    if (!isFinePointer) {
        cursor.style.display = 'none';
        return;
    }

    const dot = cursor.querySelector('.sw-cursor-dot');
    const ring = cursor.querySelector('.sw-cursor-ring');
    let reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let mouseX = -100;
    let mouseY = -100;
    let ringX = -100;
    let ringY = -100;
    let visible = false;

    document.body.classList.add('has-custom-cursor');

    window.ShadowWatchCursor = {
        setReducedMotion(flag) {
            reducedMotion = Boolean(flag);
        },
    };

    window.addEventListener('pointermove', (e) => {
        mouseX = e.clientX;
        mouseY = e.clientY;
        if (!visible) {
            visible = true;
            cursor.classList.add('is-visible');
            ringX = mouseX;
            ringY = mouseY;
        }
        if (dot) {
            dot.style.transform = `translate3d(${mouseX}px, ${mouseY}px, 0)`;
        }
        if (reducedMotion && ring) {
            ring.style.transform = `translate3d(${mouseX}px, ${mouseY}px, 0)`;
        }
    }, { passive: true });

    document.addEventListener('pointerover', (e) => {
        const target = e.target;
        if (!(target instanceof Element)) return;
        const interactive = target.closest('a, button, input, select, [data-cursor="interactive"]');
        cursor.classList.toggle('is-hover', Boolean(interactive));
    });

    document.addEventListener('pointerdown', () => cursor.classList.add('is-down'));
    document.addEventListener('pointerup', () => cursor.classList.remove('is-down'));
    document.addEventListener('mouseleave', () => {
        visible = false;
        cursor.classList.remove('is-visible');
    });

    function tick() {
        requestAnimationFrame(tick);
        if (!visible || reducedMotion || !ring) return;
        ringX += (mouseX - ringX) * 0.16;
        ringY += (mouseY - ringY) * 0.16;
        ring.style.transform = `translate3d(${ringX}px, ${ringY}px, 0)`;
    }
    tick();
})();
