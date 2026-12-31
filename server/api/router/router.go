// Package router registers the API's HTTP routes on a gonic engine.
package router

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

// Init wires all routes and the not-found / method-not-allowed handlers onto
// engine. Application handlers return their payload (or an error) through the
// uniform response envelope via Context.Resp; add them here.
func Init(engine *gonic.Engine, instances instance.Service) {
	InitWithComposable(engine, instances, nil)
}

// InitWithComposable wires the Local /instances routes and, when composableDeps
// is non-nil, the authenticated Local /composable routes.
func InitWithComposable(engine *gonic.Engine, instances instance.Service, composableDeps *ComposableDeps) {
	// Unknown route / method: return only the status code with an empty body so
	// the browser shows its own default page.
	engine.NoRoute(func(c *gonic.Context) { c.AbortWithStatus(http.StatusNotFound) })
	engine.NoMethod(func(c *gonic.Context) { c.AbortWithStatus(http.StatusMethodNotAllowed) })

	engine.GET("/health", func(c *gonic.Context) {
		c.Resp(gin.H{"status": "ok"})
	})

	h := instanceHandler{service: instances}
	instScope := middleware.RequireScope(middleware.ScopeInstancesAdmin)
	engine.POST("/instances", instScope, h.create)
	engine.GET("/instances", instScope, h.list)
	engine.GET("/instances/:id", instScope, h.inspect)
	engine.POST("/instances/:id/start", instScope, h.start)
	engine.POST("/instances/:id/stop", instScope, h.stop)
	engine.POST("/instances/:id/exec", instScope, h.exec)
	engine.POST("/instances/:id/exec/jobs", instScope, h.startExecJob)
	engine.GET("/instances/:id/exec/jobs", instScope, h.lookupExecJobByCallID)
	engine.GET("/instances/:id/exec/jobs/:job_id", instScope, h.pollExecJob)
	engine.GET("/instances/:id/exec/jobs/:job_id/stream", instScope, h.streamExecJob)
	engine.POST("/instances/:id/exec/jobs/:job_id/cancel", instScope, h.cancelExecJob)
	engine.POST("/instances/:id/code/contexts", instScope, h.createCodeContext)
	engine.GET("/instances/:id/code/contexts", instScope, h.listCodeContexts)
	engine.POST("/instances/:id/code/contexts/:context_id/execute", instScope, h.executeCode)
	engine.POST("/instances/:id/code/contexts/:context_id/reset", instScope, h.resetCodeContext)
	engine.DELETE("/instances/:id/code/contexts/:context_id", instScope, h.deleteCodeContext)
	engine.GET("/instances/:id/files", instScope, h.readFile)
	engine.PUT("/instances/:id/files", instScope, h.writeFile)
	engine.DELETE("/instances/:id/files", instScope, h.deleteFile)
	engine.PUT("/instances/:id/files/archive", instScope, h.extractArchive)
	engine.GET("/instances/:id/files/archive", instScope, h.packArchive)
	engine.DELETE("/instances/:id", instScope, h.remove)

	if composableDeps != nil && composableDeps.Manager != nil {
		registerComposableRoutes(engine, composableDeps)
	}
}

// InitComposableOnly wires ONLY /health and the authenticated /composable/*
// routes (zero /instances surface), used by the dedicated production HA
// `sandbox composable serve` control plane (ADR 0066).
func InitComposableOnly(engine *gonic.Engine, composableDeps *ComposableDeps) {
	engine.NoRoute(func(c *gonic.Context) { c.AbortWithStatus(http.StatusNotFound) })
	engine.NoMethod(func(c *gonic.Context) { c.AbortWithStatus(http.StatusMethodNotAllowed) })

	engine.GET("/health", func(c *gonic.Context) {
		c.Resp(gin.H{"status": "ok"})
	})
	if composableDeps != nil && composableDeps.Manager != nil {
		registerComposableRoutes(engine, composableDeps)
	}
}

func registerComposableRoutes(engine *gonic.Engine, composableDeps *ComposableDeps) {
	instScope := middleware.RequireScope(middleware.ScopeInstancesAdmin)
	ch := composableHandler{
		manager:            composableDeps.Manager,
		grants:             composableDeps.Grants,
		live:               composableDeps.Live,
		recordings:         composableDeps.Recordings,
		metering:           composableDeps.Metering,
		hibernation:        composableDeps.Hibernation,
		erasure:            composableDeps.Erasure,
		reloadCapabilities: composableDeps.ReloadCapabilities,
	}
	rd := middleware.RequireScope(middleware.ScopeComposableRd)
	rw := middleware.RequireScope(middleware.ScopeComposableRW)
	grt := middleware.RequireAnyScope(middleware.ScopeComposableGrt, middleware.ScopeComposableGrtView)
	grtCtrl := middleware.RequireScope(middleware.ScopeComposableGrt)
	mtr := middleware.RequireScope(middleware.ScopeComposableMetering)

	engine.GET("/composable/capabilities", rd, ch.listCapabilities)
	engine.GET("/composable/network-policies", rd, ch.listNetworkPolicies)
	engine.POST("/composable/capabilities/reload", instScope, ch.reloadCapabilitiesHandler)
	engine.GET("/composable/metering/events", mtr, ch.readMeteringEvents)
	engine.POST("/composable/metering/ack", mtr, ch.ackMeteringEvents)
	engine.POST("/composable/workspaces", rw, ch.createWorkspace)
	engine.GET("/composable/workspaces", rd, ch.listWorkspaces)
	engine.GET("/composable/workspaces/:id", rd, ch.inspectWorkspace)
	engine.GET("/composable/workspaces/:id/changes", rd, ch.workspaceChanges)
	engine.GET("/composable/workspaces/:id/egress/events", rd, ch.workspaceEgressEvents)
	engine.POST("/composable/workspaces/:id/slots", rw, ch.attachSlot)
	engine.POST("/composable/workspaces/:id/capabilities/:capability/ensure", rw, ch.ensureCapability)
	engine.POST("/composable/workspaces/:id/exec", rw, ch.execInWorkspace)
	engine.POST("/composable/workspaces/:id/exec/jobs", rw, ch.startWorkspaceExecJob)
	engine.GET("/composable/workspaces/:id/exec/jobs", rd, ch.lookupWorkspaceExecJobByCallID)
	engine.GET("/composable/workspaces/:id/exec/jobs/:job_id", rd, ch.pollWorkspaceExecJob)
	engine.GET("/composable/workspaces/:id/exec/jobs/:job_id/stream", rd, ch.streamWorkspaceExecJob)
	engine.POST("/composable/workspaces/:id/exec/jobs/:job_id/cancel", rw, ch.cancelWorkspaceExecJob)
	engine.GET("/composable/workspaces/:id/files", rd, ch.readWorkspaceFile)
	engine.PUT("/composable/workspaces/:id/files", rw, ch.writeWorkspaceFile)
	engine.DELETE("/composable/workspaces/:id/files", rw, ch.deleteWorkspaceFile)
	engine.PUT("/composable/workspaces/:id/files/archive", rw, ch.extractWorkspaceArchive)
	engine.GET("/composable/workspaces/:id/files/archive", rd, ch.packWorkspaceArchive)
	engine.POST("/composable/workspaces/:id/code/contexts", rw, ch.createWorkspaceCodeContext)
	engine.GET("/composable/workspaces/:id/code/contexts", rd, ch.listWorkspaceCodeContexts)
	engine.POST("/composable/workspaces/:id/code/contexts/:context_id/execute", rw, ch.executeWorkspaceCode)
	engine.POST("/composable/workspaces/:id/code/contexts/:context_id/reset", rw, ch.resetWorkspaceCodeContext)
	engine.DELETE("/composable/workspaces/:id/code/contexts/:context_id", rw, ch.deleteWorkspaceCodeContext)
	engine.DELETE("/composable/workspaces/:id/slots/:slot", rw, ch.detachSlot)
	engine.GET("/composable/workspaces/:id/slots/:slot/frame", rd, ch.captureSlotFrame)
	engine.POST("/composable/workspaces/:id/slots/:slot/recordings", rw, ch.createSlotRecording)
	engine.GET("/composable/workspaces/:id/recordings", rd, ch.listWorkspaceRecordings)
	engine.GET("/composable/recordings/:recording_id", rd, ch.getRecording)
	engine.GET("/composable/recordings/:recording_id/clock", rd, ch.sampleRecordingClock)
	engine.POST("/composable/recordings/:recording_id/finalize", rw, ch.finalizeRecording)
	engine.GET("/composable/recordings/:recording_id/video", rd, ch.serveRecordingVideo)
	engine.HEAD("/composable/recordings/:recording_id/video", rd, ch.serveRecordingVideo)
	engine.DELETE("/composable/recordings/:recording_id", rw, ch.deleteRecording)
	engine.POST("/composable/workspaces/:id/slots/:slot/connections", grt, ch.issueLiveConnection)
	engine.POST("/composable/connections/:connection_id/mode", grt, ch.updateLiveConnectionMode)
	engine.DELETE("/composable/connections/:connection_id", grt, ch.revokeLiveConnection)
	engine.POST("/composable/workspaces/:id/slots/:slot/control-leases", grtCtrl, ch.acquireControlLease)
	engine.POST("/composable/control-leases/:lease_id/renew", grtCtrl, ch.renewControlLease)
	engine.DELETE("/composable/control-leases/:lease_id", grtCtrl, ch.releaseControlLease)
	engine.POST("/composable/workspaces/:id/slots/:slot/grants", grt, ch.issueGrant)
	engine.DELETE("/composable/grants/:id", grt, ch.revokeGrant)
	engine.POST("/composable/workspaces/:id/snapshots", rw, ch.createSnapshot)
	engine.GET("/composable/workspaces/:id/snapshots", rd, ch.listWorkspaceSnapshots)
	engine.GET("/composable/snapshots", rd, ch.listTenantSnapshots)
	engine.POST("/composable/workspaces/:id/snapshots/:snapshot_id/restore", rw, ch.restoreSnapshot)
	engine.DELETE("/composable/snapshots/:snapshot_id", rw, ch.deleteSnapshot)
	// L2: Register optional lifecycle routes ONLY when their respective
	// capability is explicitly enabled (zero route surface when disabled).
	if composableDeps.Hibernation != nil {
		engine.POST("/composable/workspaces/:id/hibernate", rw, ch.hibernateWorkspace)
		engine.POST("/composable/workspaces/:id/hydrate", rw, ch.hydrateWorkspace)
		engine.GET("/composable/workspaces/:id/hibernation", rd, ch.getHibernationStatus)
	}
	if composableDeps.Erasure != nil {
		engine.POST("/composable/workspaces/:id/erase", rw, ch.eraseWorkspace)
		engine.GET("/composable/workspaces/:id/erasure", rd, ch.getErasureStatus)
	}
	engine.DELETE("/composable/workspaces/:id", rw, ch.destroyWorkspace)
}
