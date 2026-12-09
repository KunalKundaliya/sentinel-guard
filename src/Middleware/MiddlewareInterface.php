<?php
declare(strict_types=1);

namespace ShadowWatch\Middleware;

use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;

interface MiddlewareInterface
{
    public function handle(Request $request, callable $next): Response;
}
