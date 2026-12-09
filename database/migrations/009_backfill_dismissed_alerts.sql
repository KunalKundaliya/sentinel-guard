UPDATE threat_alerts
SET review_outcome = 'false_positive',
    reviewed_by = COALESCE(reviewed_by, 'legacy_migration'),
    reviewed_at = COALESCE(reviewed_at, created_at)
WHERE status = 'dismissed'
  AND review_outcome = 'pending';
