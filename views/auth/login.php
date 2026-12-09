<?php
use ShadowWatch\Core\View;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= View::e($title ?? 'Sign In — SHADOWWATCH') ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Cinzel:wght@500;700&family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/assets/css/shadowwatch.css">
</head>
<body class="sw-body sw-auth-page">
    <canvas id="sw-webgl-canvas" class="sw-webgl-canvas" aria-hidden="true"></canvas>
    <div class="sw-vignette" aria-hidden="true"></div>
    <div id="sw-cursor" class="sw-cursor" aria-hidden="true">
        <span class="sw-cursor-dot"></span>
        <span class="sw-cursor-ring"></span>
    </div>

    <div class="sw-monument-wordmark sw-auth-wordmark" aria-hidden="true">SHADOW</div>

    <main class="sw-auth-wrapper">
        <section class="sw-glass-panel sw-auth-card">
            <div class="sw-kicker">
                <span class="sw-vermilion-dot"></span>
                <span>SECTOR 00 — AUTHENTICATION GATE</span>
            </div>
            <h1 class="sw-editorial-title sw-auth-title">
                WHERE STILLNESS<br>REVEALS THE UNSEEN.
            </h1>
            <p class="sw-muted sw-auth-desc">
                Enter the ShadowWatch command threshold. Operator credentials are verified via Argon2id and RBAC policy.
            </p>

            <?php if (!empty($error)): ?>
                <div class="sw-alert-error" role="alert"><?= View::e($error) ?></div>
            <?php endif; ?>

            <form method="POST" action="/login" class="sw-form">
                <input type="hidden" name="_csrf" value="<?= View::e($csrfToken ?? '') ?>">
                <label class="sw-label">
                    <span>Operator Identifier</span>
                    <input class="sw-input" type="text" name="username" required autocomplete="username" placeholder="admin">
                </label>
                <label class="sw-label">
                    <span>Access Passphrase</span>
                    <input class="sw-input" type="password" name="password" required autocomplete="current-password" placeholder="••••••••••••">
                </label>
                <button type="submit" class="sw-btn sw-btn-vermilion sw-btn-full" data-cursor="interactive">
                    Enter Watchtower
                </button>
            </form>
        </section>
    </main>

    <script type="module" src="/assets/js/scene3d.js"></script>
    <script src="/assets/js/cursor.js" defer></script>
</body>
</html>
