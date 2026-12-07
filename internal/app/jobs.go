package app

import (
	"context"
	"log"
	"time"
)

const (
	auditPurgeEvery   = 24 * time.Hour
	sessionPurgeEvery = time.Hour
)

// RunJobs purges old audit rows and expired sessions once immediately, then
// periodically, until ctx is done.
func (a *App) RunJobs(ctx context.Context) { a.runJobs(ctx, auditPurgeEvery, sessionPurgeEvery) }

func (a *App) runJobs(ctx context.Context, auditEvery, sessionEvery time.Duration) {
	purgeAudit := func() {
		if _, err := a.Audit.Purge(ctx, a.Cfg.AuditRetention); err != nil && ctx.Err() == nil {
			log.Printf("job: audit purge failed: %v", err)
		}
	}
	purgeSessions := func() {
		if _, err := a.Sessions.PurgeExpired(ctx); err != nil && ctx.Err() == nil {
			log.Printf("job: session purge failed: %v", err)
		}
	}
	purgeAudit()
	purgeSessions()
	at, st := time.NewTicker(auditEvery), time.NewTicker(sessionEvery)
	defer at.Stop()
	defer st.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-at.C:
			purgeAudit()
		case <-st.C:
			purgeSessions()
		}
	}
}
