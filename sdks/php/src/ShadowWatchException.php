<?php
declare(strict_types=1);

namespace ShadowWatch\Sdk;

use RuntimeException;
use Throwable;

/**
 * Typed exception raised by the SHADOWWATCH PHP SDK on transport or API errors.
 */
final class ShadowWatchException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $statusCode = 0,
        public readonly string $errorCode = 'SDK_ERROR',
        public readonly array $details = [],
        ?Throwable $previous = null
    ) {
        parent::__construct($message, $statusCode, $previous);
    }
}
