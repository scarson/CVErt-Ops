// ABOUTME: Sets GOMEMLIMIT from the container's cgroup memory limit when the binary runs on Linux.
// ABOUTME: The memory limit it reads comes from Linux cgroups, so the import is built for Linux only.
package main

import (
	// Automatically sets GOMEMLIMIT from the cgroup memory limit so that
	// the Go GC triggers before the OOM killer fires in containers
	// (PLAN.md §18.3). The limit comes from Linux cgroups, which other
	// systems do not have.
	_ "github.com/KimMachineGun/automemlimit"
)
