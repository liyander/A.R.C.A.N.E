package db

import (
	"database/sql"
	"time"
)

// billingExhaustion matches a failover reason that needs the operator (no
// credit, billing off, payment owed). Those profiles stay exhausted. Every
// other quota failure, such as a per-minute rate limit reported as Google's bare
// RESOURCE_EXHAUSTED or a daily free tier, recovers with time.
const billingExhaustion = `(insufficient_quota|billing|credit balance|insufficient credit|insufficient balance|balance is too low|payment required|余额不足|欠费)`

// ReviveTaskLLMProfiles makes a task's quota-exhausted profiles usable again
// once they have been exhausted for longer than after, unless the reason was
// billing. When a revived profile sits earlier in the chain than the active
// one (or the chain had run out), the task moves back to it, so one
// rate-limited minute does not leave a task on its fallback for good. Returns
// the profile the task moved to, or 0.
//
// A bare RESOURCE_EXHAUSTED (Google's answer to both a per-minute limit and a
// spent daily quota) comes back after quick instead, unless it names a daily
// limit: it is far more often the per-minute one.
func (d *DB) ReviveTaskLLMProfiles(taskID int64, after, quick time.Duration) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var active sql.NullInt64
	if err := tx.QueryRow(`SELECT active_llm_profile_id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&active); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE task_llm_profiles
SET status='ready', last_error=NULL, exhausted_at=NULL, updated_at=now()
WHERE task_id=$1 AND status='quota_exhausted'
  AND COALESCE(last_error,'') !~* $3
  AND (exhausted_at < now() - make_interval(secs => $2)
       OR (exhausted_at < now() - make_interval(secs => $4)
           AND last_error ~* 'resource[_ ]exhausted|resource has been exhausted'
           AND last_error !~* 'daily|per[_ -]?day'))`, taskID, after.Seconds(), billingExhaustion, quick.Seconds())
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, tx.Commit()
	}
	activePos := int64(1 << 30)
	if active.Valid {
		if err := tx.QueryRow(`SELECT position FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`, taskID, active.Int64).Scan(&activePos); err != nil && err != sql.ErrNoRows {
			return 0, err
		}
	}
	var first int64
	err = tx.QueryRow(`SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND status='ready' AND position < $2
ORDER BY position LIMIT 1`, taskID, activePos).Scan(&first)
	if err == sql.ErrNoRows {
		return 0, tx.Commit()
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, taskID, first); err != nil {
		return 0, err
	}
	return first, tx.Commit()
}
