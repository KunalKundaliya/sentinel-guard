<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Services\DashboardAnalyticsService;

final class DashboardApiController
{
    public function metrics(Request $request): Response
    {
        $range = $request->query('range', '24h');
        $from = $request->query('from');
        $to = $request->query('to');

        $metrics = DashboardAnalyticsService::getMetrics(
            is_string($range) ? $range : '24h',
            is_string($from) ? $from : null,
            is_string($to) ? $to : null
        );

        return Response::success($metrics);
    }
}
