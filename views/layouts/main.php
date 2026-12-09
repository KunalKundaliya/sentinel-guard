<?php
use ShadowWatch\Core\View;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= View::e($title ?? 'SHADOWWATCH') ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Cinzel:wght@500;700&family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/assets/css/shadowwatch.css">
</head>
<body class="sw-body">
    <canvas id="sw-webgl-canvas" class="sw-webgl-canvas" aria-hidden="true"></canvas>
    <div class="sw-vignette" aria-hidden="true"></div>
    <div id="sw-cursor" class="sw-cursor" aria-hidden="true">
        <span class="sw-cursor-dot"></span>
        <span class="sw-cursor-ring"></span>
    </div>

    <?= $content ?? '' ?>

    <script type="module" src="/assets/js/scene3d.js"></script>
    <script src="/assets/js/cursor.js" defer></script>
    <script src="/assets/js/sse-client.js" defer></script>
    <script src="/assets/js/app.js" defer></script>
</body>
</html>
