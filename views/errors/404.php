<?php
use ShadowWatch\Core\View;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>404 — SHADOWWATCH</title>
    <link rel="stylesheet" href="/assets/css/shadowwatch.css">
</head>
<body class="sw-body sw-center">
    <main class="sw-card sw-auth-card">
        <div class="sw-brand">SHADOWWATCH</div>
        <h1 class="sw-h1">404 — Route Not Found</h1>
        <p class="sw-muted">No endpoint is registered for <code><?= View::e($path ?? '/') ?></code>.</p>
        <a class="sw-btn sw-btn-primary" href="/dashboard">Return to Command Center</a>
    </main>
</body>
</html>
