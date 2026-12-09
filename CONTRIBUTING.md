# Contributing

## Development Setup

1. Copy `.env.example` to `.env` and configure PostgreSQL.
2. Run `php bin/migrate.php` and `php bin/seed.php`.
3. Start the app with `php -S 127.0.0.1:8080 -t public public/index.php`.
4. Run `php bin/worker.php` separately when testing asynchronous events.

## Before Submitting

- Keep changes focused and preserve existing project conventions.
- Add or update smoke/integration coverage for behavioral changes.
- Run `php tests/smoke_test.php`.
- Run JavaScript syntax checks for touched browser assets.
- Never commit `.env`, credentials, API secrets, database dumps, or runtime session data.

## Reporting Issues

Include reproduction steps, environment details, expected behavior, actual behavior, and relevant sanitized logs. Do not include live API keys or secrets.
